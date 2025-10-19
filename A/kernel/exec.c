#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#include "elf.h"
#include "stat.h"
#include "file.h"

void
build_swap_name(int pid, char *buf, int max)
{
  char digits[16];
  int pos = 0, len = 0;

  if(pid == 0) {
    digits[pos++] = '0';
  } else {
    int temp = pid;
    while(temp > 0) {
      digits[pos++] = (temp % 10) + '0';
      temp /= 10;
    }
    int j = 0;
    while(j < pos/2) {
      char ch = digits[j];
      digits[j] = digits[pos-1-j];
      digits[pos-1-j] = ch;
      j++;
    }
  }
  digits[pos] = '\0';
  
  safestrcpy(buf, "/pgswp", max);
  len = strlen(buf);
  safestrcpy(buf + len, digits, max - len);
}

int make_swap_for_proc(struct proc *p)
{
  if(p->swap != 0 && p->swap->ip != 0) {
    return 0;
  }
  
  char name_buf[MAXPATH];
  struct inode *new_inode;
  
  build_swap_name(p->pid, name_buf, MAXPATH);
  
  begin_op();
  new_inode = create(name_buf, T_FILE, 0, 0);
  if(new_inode == 0) {
    end_op();
    return -1;
  }
  
  if((p->swap = filealloc()) == 0) {
    iunlockput(new_inode);
    end_op();
    return -1;
  }
  
  p->swap->type = FD_INODE;
  p->swap->ip = new_inode;
  p->swap->readable = 1;
  p->swap->writable = 1;
  p->swap->off = 0;
  
  iunlock(new_inode);
  end_op();
  
  return 0;
}

int perms_from_flags(int flags)
{
  int perm = 0;
  if(flags & 0x1)
    perm = PTE_X;
  if(flags & 0x2)
    perm |= PTE_W;
  if(flags & 0x4)
    perm |= PTE_R;
  return perm;
}

int
kexec(char *path, char **argv)
{
  char *s, *last;
  int i, off;
  uint64 argc, sz = 0, sp, ustack[MAXARG], stackbase;
  struct elfhdr elf;
  struct inode *ip;
  struct proghdr ph;
  pagetable_t pagetable = 0, oldpagetable;
  struct proc *p = myproc();

  begin_op();

  if((ip = namei(path)) == 0) {
    end_op();
    return -1;
  }
  ilock(ip);

  p->exe_file = idup(ip);

  if(readi(ip, 0, (uint64)&elf, 0, sizeof(elf)) != sizeof(elf))
    goto bad;

  if(elf.magic != ELF_MAGIC)
    goto bad;

  if((pagetable = proc_pagetable(p)) == 0)
    goto bad;

  uint64 txt_lo = -1, txt_hi = 0, dat_lo = -1, dat_hi = 0;

  i = 0;
  off = elf.phoff;
  while(i < elf.phnum) {
    if(readi(ip, 0, (uint64)&ph, off, sizeof(ph)) != sizeof(ph))
      goto bad;
    
    if(ph.type == ELF_PROG_LOAD) {
      if(ph.memsz < ph.filesz)
        goto bad;
      if(ph.vaddr + ph.memsz < ph.vaddr)
        goto bad;

      if(ph.vaddr + ph.memsz > sz)
        sz = ph.vaddr + ph.memsz;

      if(perms_from_flags(ph.flags) & PTE_X) {
        if(txt_lo == -1) txt_lo = ph.vaddr;
        txt_hi = ph.vaddr + ph.memsz;
        p->text_size = ph.vaddr + ph.memsz;
      } else {
        if(dat_lo == -1) dat_lo = ph.vaddr;
        dat_hi = ph.vaddr + ph.memsz;
        p->data_size = ph.vaddr + ph.memsz;
      }
    }
    
    i++;
    off += sizeof(ph);
  }
  iunlockput(ip);
  end_op();
  ip = 0;

  uint64 oldsz = p->sz;

  char name_buf[MAXPATH];
  struct inode *swap_node;

  begin_op();
  build_swap_name(p->pid, name_buf, MAXPATH);
  swap_node = create(name_buf, T_FILE, 0, 0);
  if(swap_node == 0) {
    end_op();
    goto bad;
  }
  
  if((p->swap = filealloc()) == 0) {
    iunlockput(swap_node);
    end_op();
    goto bad;
  }
  p->swap->type = FD_INODE;
  p->swap->ip = swap_node;
  p->swap->readable = 1;
  p->swap->writable = 1;
  p->swap->off = 0;
  
  iunlock(swap_node);
  end_op();

  sz = PGROUNDUP(sz);
  uint64 sz1;
  if((sz1 = uvmalloc(pagetable, sz, sz + (USERSTACK+1)*PGSIZE, PTE_W)) == 0)
    goto bad;
  sz = sz1;
  uvmclear(pagetable, sz-(USERSTACK+1)*PGSIZE);
  sp = sz;
  stackbase = sp - USERSTACK*PGSIZE;

  argc = 0;
  while(argv[argc]) {
    if(argc >= MAXARG)
      goto bad;
    sp -= strlen(argv[argc]) + 1;
    sp -= sp % 16;
    if(sp < stackbase)
      goto bad;
    if(copyout(pagetable, sp, argv[argc], strlen(argv[argc]) + 1) < 0)
      goto bad;
    ustack[argc] = sp;
    argc++;
  }
  ustack[argc] = 0;

  sp -= (argc+1) * sizeof(uint64);
  sp -= sp % 16;
  if(sp < stackbase)
    goto bad;
  if(copyout(pagetable, sp, (char *)ustack, (argc+1)*sizeof(uint64)) < 0)
    goto bad;

  p->trapframe->a1 = sp;

  for(last=s=path; *s; s++)
    if(*s == '/')
      last = s+1;
  safestrcpy(p->name, last, sizeof(p->name));
    
  oldpagetable = p->pagetable;
  p->pagetable = pagetable;
  p->sz = sz;
  p->trapframe->epc = elf.entry;
  p->trapframe->sp = sp;
  proc_freepagetable(oldpagetable, oldsz);

  uint64 stk_top = sz;
  
  if(dat_lo == -1) {
    dat_lo = dat_hi = txt_hi;
    p->data_size = dat_hi;
  }
  printf("[pid %d] INIT-LAZYMAP text=[0x%lx,0x%lx) data=[0x%lx,0x%lx) heap_start=0x%lx stack_top=0x%lx\n",
    p->pid, txt_lo, txt_hi, dat_lo, dat_hi, PGROUNDUP(dat_hi), stk_top);

  if(ip) {
    iunlockput(ip);
    end_op();
  }
  return argc;

 bad:
  if(pagetable)
    proc_freepagetable(pagetable, sz);
  if(ip) {
    iunlockput(ip);
    end_op();
  }
  return -1;
}
