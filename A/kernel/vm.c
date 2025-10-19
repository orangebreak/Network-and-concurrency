#include "param.h"
#include "types.h"
#include "memlayout.h"
#include "elf.h"
#include "riscv.h"
#include "defs.h"
#include "spinlock.h"
#include "proc.h"
#include "fs.h"
#include "sleeplock.h"
#include "file.h"
#include "memstat.h"

/*
 * the kernel's page table.
 */
pagetable_t kernel_pagetable;

extern char etext[];  // kernel.ld sets this to end of kernel code.

extern char trampoline[]; // trampoline.S

// Make a direct-map page table for the kernel.
pagetable_t
kvmmake(void)
{
  pagetable_t kpgtbl;

  kpgtbl = (pagetable_t) kalloc();
  memset(kpgtbl, 0, PGSIZE);

  // uart registers
  kvmmap(kpgtbl, UART0, UART0, PGSIZE, PTE_R | PTE_W);

  // virtio mmio disk interface
  kvmmap(kpgtbl, VIRTIO0, VIRTIO0, PGSIZE, PTE_R | PTE_W);

  // PLIC
  kvmmap(kpgtbl, PLIC, PLIC, 0x4000000, PTE_R | PTE_W);

  // map kernel text executable and read-only.
  kvmmap(kpgtbl, KERNBASE, KERNBASE, (uint64)etext-KERNBASE, PTE_R | PTE_X);

  // map kernel data and the physical RAM we'll make use of.
  kvmmap(kpgtbl, (uint64)etext, (uint64)etext, PHYSTOP-(uint64)etext, PTE_R | PTE_W);

  // map the trampoline for trap entry/exit to
  // the highest virtual address in the kernel.
  kvmmap(kpgtbl, TRAMPOLINE, (uint64)trampoline, PGSIZE, PTE_R | PTE_X);

  // allocate and map a kernel stack for each process.
  proc_mapstacks(kpgtbl);
  
  return kpgtbl;
}

// add a mapping to the kernel page table.
// only used when booting.
// does not flush TLB or enable paging.
void
kvmmap(pagetable_t kpgtbl, uint64 va, uint64 pa, uint64 sz, int perm)
{
  if(mappages(kpgtbl, va, sz, pa, perm) != 0)
    panic("kvmmap");
}

// Initialize the kernel_pagetable, shared by all CPUs.
void
kvminit(void)
{
  kernel_pagetable = kvmmake();
}

// Switch the current CPU's h/w page table register to
// the kernel's page table, and enable paging.
void
kvminithart()
{
  // wait for any previous writes to the page table memory to finish.
  sfence_vma();

  w_satp(MAKE_SATP(kernel_pagetable));

  // flush stale entries from the TLB.
  sfence_vma();
}

// Return the address of the PTE in page table pagetable
// that corresponds to virtual address va.  If alloc!=0,
// create any required page-table pages.
//
// The risc-v Sv39 scheme has three levels of page-table
// pages. A page-table page contains 512 64-bit PTEs.
// A 64-bit virtual address is split into five fields:
//   39..63 -- must be zero.
//   30..38 -- 9 bits of level-2 index.
//   21..29 -- 9 bits of level-1 index.
//   12..20 -- 9 bits of level-0 index.
//    0..11 -- 12 bits of byte offset within the page.
pte_t *
walk(pagetable_t pagetable, uint64 va, int alloc)
{
  if(va >= MAXVA)
    panic("walk");

  for(int level = 2; level > 0; level--) {
    pte_t *pte = &pagetable[PX(level, va)];
    if(*pte & PTE_V) {
      pagetable = (pagetable_t)PTE2PA(*pte);
    } else {
      if(!alloc || (pagetable = (pde_t*)kalloc()) == 0)
        return 0;
      memset(pagetable, 0, PGSIZE);
      *pte = PA2PTE(pagetable) | PTE_V;
    }
  }
  return &pagetable[PX(0, va)];
}

// Look up a virtual address, return the physical address,
// or 0 if not mapped.
// Can only be used to look up user pages.
uint64
walkaddr(pagetable_t pagetable, uint64 va)
{
  pte_t *pte;
  uint64 pa;

  if(va >= MAXVA)
    return 0;

  pte = walk(pagetable, va, 0);
  if(pte == 0)
    return 0;
  if((*pte & PTE_V) == 0)
    return 0;
  if((*pte & PTE_U) == 0)
    return 0;
  pa = PTE2PA(*pte);
  return pa;
}

// Create PTEs for virtual addresses starting at va that refer to
// physical addresses starting at pa.
// va and size MUST be page-aligned.
// Returns 0 on success, -1 if walk() couldn't
// allocate a needed page-table page.
int
mappages(pagetable_t pagetable, uint64 va, uint64 size, uint64 pa, int perm)
{
  uint64 a, last;
  pte_t *pte;

  if((va % PGSIZE) != 0)
    panic("mappages: va not aligned");

  if((size % PGSIZE) != 0)
    panic("mappages: size not aligned");

  if(size == 0)
    panic("mappages: size");
  
  a = va;
  last = va + size - PGSIZE;
  for(;;){
    if((pte = walk(pagetable, a, 1)) == 0)
      return -1;
    if(*pte & PTE_V)
      panic("mappages: remap");
    *pte = PA2PTE(pa) | perm | PTE_V;
    if(a == last)
      break;
    a += PGSIZE;
    pa += PGSIZE;
  }
  return 0;
}

// create an empty user page table.
// returns 0 if out of memory.
pagetable_t
uvmcreate()
{
  pagetable_t pagetable;
  pagetable = (pagetable_t) kalloc();
  if(pagetable == 0)
    return 0;
  memset(pagetable, 0, PGSIZE);
  return pagetable;
}

// Remove npages of mappings starting from va. va must be
// page-aligned. It's OK if the mappings don't exist.
// Optionally free the physical memory.
void
uvmunmap(pagetable_t pagetable, uint64 va, uint64 npages, int do_free)
{
  uint64 a;
  pte_t *pte;

  if((va % PGSIZE) != 0)
    panic("uvmunmap: not aligned");

  for(a = va; a < va + npages*PGSIZE; a += PGSIZE){
    if((pte = walk(pagetable, a, 0)) == 0) // leaf page table entry allocated?
      continue;   
    if((*pte & PTE_V) == 0)  // has physical page been allocated?
      continue;
    if(do_free){
      uint64 pa = PTE2PA(*pte);
      kfree((void*)pa);
    }
    *pte = 0;
  }
}

// Allocate PTEs and physical memory to grow a process from oldsz to
// newsz, which need not be page aligned.  Returns new size or 0 on error.
uint64
uvmalloc(pagetable_t pagetable, uint64 oldsz, uint64 newsz, int xperm)
{
  char *mem;
  uint64 a;

  if(newsz < oldsz)
    return oldsz;

  oldsz = PGROUNDUP(oldsz);
  a = oldsz;
  while(a < newsz) {
    mem = kalloc();
    if(mem == 0) {
      uvmdealloc(pagetable, a, oldsz);
      return 0;
    }
    memset(mem, 0, PGSIZE);
    if(mappages(pagetable, a, PGSIZE, (uint64)mem, PTE_R|PTE_U|(xperm & ~PTE_W)) != 0) {
      kfree(mem);
      uvmdealloc(pagetable, a, oldsz);
      return 0;
    }
    a += PGSIZE;
  }
  return newsz;
}

// Deallocate user pages to bring the process size from oldsz to
// newsz.  oldsz and newsz need not be page-aligned, nor does newsz
// need to be less than oldsz.  oldsz can be larger than the actual
// process size.  Returns the new process size.
uint64
uvmdealloc(pagetable_t pagetable, uint64 oldsz, uint64 newsz)
{
  if(newsz >= oldsz)
    return oldsz;

  if(PGROUNDUP(newsz) < PGROUNDUP(oldsz)){
    int npages = (PGROUNDUP(oldsz) - PGROUNDUP(newsz)) / PGSIZE;
    uvmunmap(pagetable, PGROUNDUP(newsz), npages, 1);
  }

  return newsz;
}

// Recursively free page-table pages.
// All leaf mappings must already have been removed.
void
freewalk(pagetable_t pagetable)
{
  // there are 2^9 = 512 PTEs in a page table.
  for(int i = 0; i < 512; i++){
    pte_t pte = pagetable[i];
    if((pte & PTE_V) && (pte & (PTE_R|PTE_W|PTE_X)) == 0){
      // this PTE points to a lower-level page table.
      uint64 child = PTE2PA(pte);
      freewalk((pagetable_t)child);
      pagetable[i] = 0;
    } else if(pte & PTE_V){
      panic("freewalk: leaf");
    }
  }
  kfree((void*)pagetable);
}

// Free user memory pages,
// then free page-table pages.
void
uvmfree(pagetable_t pagetable, uint64 sz)
{
  if(sz > 0)
    uvmunmap(pagetable, 0, PGROUNDUP(sz)/PGSIZE, 1);
  freewalk(pagetable);
}

// Given a parent process's page table, copy
// its memory into a child's page table.
// Copies both the page table and the
// physical memory.
// returns 0 on success, -1 on failure.
// frees any allocated pages on failure.
int
uvmcopy(pagetable_t old, pagetable_t new, uint64 sz)
{
  pte_t *pte;
  uint64 pa, i;
  uint flags;
  char *mem;

  for(i = 0; i < sz; i += PGSIZE){
    if((pte = walk(old, i, 0)) == 0)
      continue;   // page table entry hasn't been allocated
    if((*pte & PTE_V) == 0)
      continue;   // physical page hasn't been allocated
    pa = PTE2PA(*pte);
    flags = PTE_FLAGS(*pte);
    if((mem = kalloc()) == 0)
      goto err;
    memmove(mem, (char*)pa, PGSIZE);
    if(mappages(new, i, PGSIZE, (uint64)mem, flags) != 0){
      kfree(mem);
      goto err;
    }
  }
  return 0;

 err:
  uvmunmap(new, 0, i / PGSIZE, 1);
  return -1;
}

// mark a PTE invalid for user access.
// used by exec for the user stack guard page.
void
uvmclear(pagetable_t pagetable, uint64 va)
{
  pte_t *pte;
  
  pte = walk(pagetable, va, 0);
  if(pte == 0)
    panic("uvmclear");
  *pte &= ~PTE_U;
}

// Copy from kernel to user.
// Copy len bytes from src to virtual address dstva in a given page table.
// Return 0 on success, -1 on error.
int
copyout(pagetable_t pagetable, uint64 dstva, char *src, uint64 len)
{
  uint64 n, va0, pa0;
  pte_t *pte;
  struct proc *p = myproc();

  while(len > 0) {
    va0 = PGROUNDDOWN(dstva);
    if(va0 >= MAXVA)
      return -1;
  
    if(va0 < p->text_size) {
      return -1;
    }
    
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      if(va0 >= p->sz) {
        return -1;
      }
      if((pa0 = vmfault(pagetable, va0, 15)) == 0) {
        return -1;
      }
    }

    pte = walk(pagetable, va0, 0);
    if(pte == 0)
      return -1;
    if(((*pte & PTE_V) != 0) && ((*pte & PTE_W) == 0)) {
      *pte |= PTE_W;
      int i = 0;
      while(i < p->mem_count) {
        int idx = (p->fifo_start + i) % RSET_MAX_PAGES;
        if(p->pages_in_mem[idx] == va0) {
          p->page_dirty[idx] = 1;
          break;
        }
        i++;
      }
      sfence_vma();
    }
      
    n = PGSIZE - (dstva - va0);
    if(n > len)
      n = len;
    memmove((void *)(pa0 + (dstva - va0)), src, n);

    len -= n;
    src += n;
    dstva = va0 + PGSIZE;
  }
  return 0;
}

// Copy from user to kernel.
// Copy len bytes to dst from virtual address srcva in a given page table.
// Return 0 on success, -1 on error.
int
copyin(pagetable_t pagetable, char *dst, uint64 srcva, uint64 len)
{
  uint64 n, va0, pa0;

  while(len > 0) {
    va0 = PGROUNDDOWN(srcva);
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      struct proc *p = myproc();
      if(va0 >= p->sz) {
        return -1;
      }
      if((pa0 = vmfault(pagetable, va0, 13)) == 0) {
        return -1;
      }
    }
    n = PGSIZE - (srcva - va0);
    if(n > len)
      n = len;
    memmove(dst, (void *)(pa0 + (srcva - va0)), n);

    len -= n;
    dst += n;
    srcva = va0 + PGSIZE;
  }
  return 0;
}

// Copy a null-terminated string from user to kernel.
// Copy bytes to dst from virtual address srcva in a given page table,
// until a '\0', or max.
// Return 0 on success, -1 on error.
int
copyinstr(pagetable_t pagetable, char *dst, uint64 srcva, uint64 max)
{
  uint64 n, va0, pa0;
  int got_null = 0;

  while(got_null == 0 && max > 0) {
    va0 = PGROUNDDOWN(srcva);
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      if((pa0 = vmfault(pagetable, va0, 13)) == 0)
        return -1;
    }
    n = PGSIZE - (srcva - va0);
    if(n > max)
      n = max;

    char *p = (char *) (pa0 + (srcva - va0));
    while(n > 0) {
      if(*p == '\0') {
        *dst = '\0';
        got_null = 1;
        break;
      } else {
        *dst = *p;
      }
      --n;
      --max;
      p++;
      dst++;
    }

    srcva = va0 + PGSIZE;
  }
  if(got_null) {
    return 0;
  } else {
    return -1;
  }
}

static void
free_slot(struct proc *p, int slot)
{
  if(slot < 0 || slot >= MAX_SWAP_PAGES)
    panic("free_slot: invalid");
  
  int byte = slot / 8;
  int bit = slot % 8;
  
  if((p->swap_slots[byte] & (1 << bit)) == 0)
    panic("free_slot: already free");

  p->swap_slots[byte] &= ~(1 << bit);
}

static int
alloc_slot(struct proc *p)
{
  int i = 0;
  while(i < MAX_SWAP_PAGES) {
    int byte = i / 8;
    int bit = i % 8;
    if((p->swap_slots[byte] & (1 << bit)) == 0) {
      p->swap_slots[byte] |= (1 << bit);
      return i;
    }
    i++;
  }
  return -1;
}

int
do_evict(void)
{
  struct proc *p = myproc();
  uint64 victim_va;
  pte_t *pte;
  int victim_idx;

  if(p->mem_count == 0) {
    return -1;
  }

  printf("[pid %d] MEMFULL resident_count=%d max=%d\n", p->pid, p->mem_count, RSET_MAX_PAGES);

  victim_idx = p->fifo_start;
  victim_va = p->pages_in_mem[victim_idx];
  
  uint victim_seq = p->seq_num - p->mem_count;
  printf("[pid %d] VICTIM va=0x%lx seq=%d algo=FIFO\n", p->pid, victim_va, victim_seq);

  pte = walk(p->pagetable, victim_va, 0);
  if(pte == 0 || (*pte & PTE_V) == 0) {
    int i = victim_idx;
    while(i != p->fifo_end) {
      int next = (i + 1) % RSET_MAX_PAGES;
      if(next == p->fifo_end) break;
      p->pages_in_mem[i] = p->pages_in_mem[next];
      p->page_dirty[i] = p->page_dirty[next];
      i = (i + 1) % RSET_MAX_PAGES;
    }
    p->fifo_end = (p->fifo_end - 1 + RSET_MAX_PAGES) % RSET_MAX_PAGES;
    p->mem_count--;
    
    return do_evict();
  }
  
  uint64 pa = PTE2PA(*pte);
  int dirty = p->page_dirty[victim_idx];

  if(dirty) {
    printf("[pid %d] EVICT va=0x%lx state=dirty\n", p->pid, victim_va);
    
    if(p->swap == 0 || p->swap->ip == 0) {
      if(make_swap_for_proc(p) < 0) {
        printf("[pid %d] SWAPMISSING cannot-create-swap-file\n", p->pid);
        printf("[pid %d] KILL no-swap-file\n", p->pid);
        setkilled(p);
        return -1;
      }
    }

    begin_op();
    int slot = alloc_slot(p);
    if(slot < 0) {
      end_op();
      printf("[pid %d] SWAPFULL\n", p->pid);
      printf("[pid %d] KILL swap-exhausted\n", p->pid);
      setkilled(p);
      return -1;
    }
    
    ilock(p->swap->ip);
    int written = writei(p->swap->ip, 0, pa, slot * PGSIZE, PGSIZE);
    iunlock(p->swap->ip);
    
    if(written != PGSIZE) {
      printf("[pid %d] SWAPFULL\n", p->pid);
      printf("[pid %d] KILL swap-write-failed written=%d expected=%d\n", p->pid, written, PGSIZE);
      free_slot(p, slot);
      end_op();
      setkilled(p);
      return -1;
    }
    end_op();

    *pte = SLOT2PTE(slot);
    printf("[pid %d] SWAPOUT va=0x%lx slot=%d\n", p->pid, victim_va, slot);
  } else {
    printf("[pid %d] EVICT va=0x%lx state=clean\n", p->pid, victim_va);
    printf("[pid %d] DISCARD va=0x%lx\n", p->pid, victim_va);
    *pte = 0;
  }
  
  kfree((void*)pa);
  sfence_vma();

  p->page_dirty[victim_idx] = 0;
  p->fifo_start = (p->fifo_start + 1) % RSET_MAX_PAGES;
  p->mem_count--;

  return 0;
}

static int
load_exec_page(pagetable_t pagetable, uint64 va, struct inode *ip, int scause)
{
  if(ip == 0) {
    return -1;
  }
  struct elfhdr elf;
  struct proghdr ph;
  uint off;
  int i;
  char *mem;
  int perm = 0;

  va = PGROUNDDOWN(va);
  ilock(ip);

  if(readi(ip, 0, (uint64)&elf, 0, sizeof(elf)) != sizeof(elf)) {
    iunlock(ip);
    return -1;
  }

  i = 0;
  off = elf.phoff;
  while(i < elf.phnum) {
    if(readi(ip, 0, (uint64)&ph, off, sizeof(ph)) != sizeof(ph)) {
      iunlock(ip);
      return -1;
    }
    
    if(ph.type == ELF_PROG_LOAD && va >= ph.vaddr && va < ph.vaddr + ph.memsz) {
      mem = kalloc();
      if(mem == 0) {
        iunlock(ip);
        return -1;
      }
      
      memset(mem, 0, PGSIZE);

      perm = perms_from_flags(ph.flags) | PTE_U;
      
      if(ph.flags & PTE_X) {
        perm &= ~PTE_W;
      } else {
        perm &= ~PTE_W;
      }

      if(mappages(pagetable, va, PGSIZE, (uint64)mem, perm) != 0) {
        kfree(mem);
        iunlock(ip);
        return -1;
      }
      
      if(ph.filesz > 0) {
        uint page_offset = va - ph.vaddr;
        if(page_offset < ph.filesz) {
          uint file_offset = ph.off + page_offset;
          uint read_size = PGSIZE;
          if(page_offset + read_size > ph.filesz)
            read_size = ph.filesz - page_offset;
          
          if(readi(ip, 0, (uint64)mem, file_offset, read_size) != read_size) {
            uvmunmap(pagetable, va, 1, 1);
            iunlock(ip);
            return -1;
          }
        }
      }

      iunlock(ip);
      return 0;
    }
    
    i++;
    off += sizeof(ph);
  }

  iunlock(ip);
  return -1;
}

static void
add_resident(struct proc *p, uint64 va)
{
  acquire(&p->lock);
  if(p->mem_count >= RSET_MAX_PAGES) {
    panic("add_resident: full");
  }
  p->pages_in_mem[p->fifo_end] = va;
  p->page_dirty[p->fifo_end] = 0;
  p->fifo_end = (p->fifo_end + 1) % RSET_MAX_PAGES;
  p->mem_count++;
  release(&p->lock);
}

uint64
vmfault(pagetable_t pagetable, uint64 va, int scause)
{
  struct proc *p = myproc();
  uint64 aligned_va;
  pte_t *pte;
  char *mem;
  char* cause = "invalid";
  char *access;

  if(scause == 12) access = "exec";
  else if(scause == 13) access = "read";
  else access = "write";

  aligned_va = PGROUNDDOWN(va);

  if(aligned_va >= MAXVA) {
    printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", p->pid, va, access);
    return 0;
  }

  pte = walk(pagetable, aligned_va, 0);

  if(pte != 0 && (*pte & PTE_V)) {
    if(scause == 15 && !(*pte & PTE_W)) {
      if(aligned_va < p->text_size) {
        return 0;
      }
      *pte |= PTE_W;
      
      int i = 0;
      while(i < p->mem_count) {
        int idx = (p->fifo_start + i) % RSET_MAX_PAGES;
        if(p->pages_in_mem[idx] == aligned_va) {
          p->page_dirty[idx] = 1;
          break;
        }
        i++;
      }
      
      sfence_vma();
      printf("[pid %d] DIRTY va=0x%lx\n", p->pid, aligned_va);
    } else if(scause == 12 && !(*pte & PTE_X)) {
      *pte |= PTE_X;
      sfence_vma();
      printf("[pid %d] EXEC va=0x%lx\n", p->pid, aligned_va);
    }
    uint64 pa = walkaddr(pagetable, aligned_va);
    return pa;
  }

  if(pte != 0 && (*pte & PTE_S) && !(*pte & PTE_V)) {
    printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=swap\n", p->pid, va, access);
    int slot = PTE2SLOT(*pte);

    printf("[pid %d] SWAPIN va=0x%lx slot=%d\n", p->pid, aligned_va, slot);

    if(p->mem_count >= RSET_MAX_PAGES) {
      if(do_evict() < 0) {
        return -1;
      }
    }

    mem = kalloc();
    if(mem == 0) return -1;

    if(p->swap == 0 || p->swap->ip == 0) {
      kfree(mem);
      return 0;
    }
    begin_op();
    ilock(p->swap->ip);
    if(readi(p->swap->ip, 0, (uint64)mem, slot * PGSIZE, PGSIZE) != PGSIZE) {
      iunlock(p->swap->ip);
      end_op();
      kfree(mem);
      return 0;
    }
    iunlock(p->swap->ip);
    end_op();
    
    free_slot(p, slot);

    if(mappages(pagetable, aligned_va, PGSIZE, (uint64)mem, PTE_U | PTE_R) != 0) {
      kfree(mem);
      return -1;
    }
    
    add_resident(p, aligned_va);
    
    printf("[pid %d] RESIDENT va=0x%lx seq=%d\n", p->pid, aligned_va, p->seq_num++);

    return (uint64)mem;
  }

  uint64 sp = p->trapframe->sp;
  if(va < sp && va >= PGROUNDDOWN(sp) - PGSIZE) {
    cause = "stack";
    printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=%s\n", p->pid, va, access, cause);

    if(p->mem_count >= RSET_MAX_PAGES) {
      if(do_evict() < 0) {
        return -1;
      }
    }

    mem = kalloc();
    if(mem == 0) return -1;
    memset(mem, 0, PGSIZE);
    
    if(mappages(pagetable, aligned_va, PGSIZE, (uint64)mem, PTE_U|PTE_R) != 0) {
      kfree(mem);
      return -1;
    }

    add_resident(p, aligned_va);
    
    printf("[pid %d] ALLOC va=0x%lx\n", p->pid, aligned_va);
    printf("[pid %d] RESIDENT va=0x%lx seq=%d\n", p->pid, aligned_va, p->seq_num++);
    return (uint64)mem;
  }

  if(va < p->sz) {
    if(scause == 12) {
      cause = "exec";
      printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=%s\n", p->pid, va, access, cause);

      if(p->mem_count >= RSET_MAX_PAGES) {
        if(do_evict() < 0) {
          return 0;
        }
      }

      if(load_exec_page(pagetable, aligned_va, p->exe_file, scause) < 0)
        return 0;

      add_resident(p, aligned_va);
      printf("[pid %d] LOADEXEC va=0x%lx\n", p->pid, aligned_va);
      printf("[pid %d] RESIDENT va=0x%lx seq=%d\n", p->pid, aligned_va, p->seq_num++);
      uint64 pa2 = walkaddr(pagetable, aligned_va);
      return pa2;
    }

    if(va >= p->data_size) {
      cause = "heap";
      printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=%s\n", p->pid, va, access, cause);
      
      if(p->mem_count >= RSET_MAX_PAGES) {
        if(do_evict() < 0) {
          return -1;
        }
      }

      mem = kalloc();
      if(mem == 0) return -1;
      memset(mem, 0, PGSIZE);
      
      if(mappages(pagetable, aligned_va, PGSIZE, (uint64)mem, PTE_U|PTE_R) != 0) {
        kfree(mem);
        return -1;
      }
      
      add_resident(p, aligned_va);
      printf("[pid %d] ALLOC va=0x%lx\n", p->pid, aligned_va);
      printf("[pid %d] RESIDENT va=0x%lx seq=%d\n", p->pid, aligned_va, p->seq_num++);
      return (uint64)mem;

    } else {
      cause = "exec";
      printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=%s\n", p->pid, va, access, cause);
      
      if(p->mem_count >= RSET_MAX_PAGES) {
        if(do_evict() < 0) {
          return -1;
        }
      }

      if(load_exec_page(pagetable, aligned_va, p->exe_file, scause) < 0)
        return -1;
        
      add_resident(p, aligned_va);
      printf("[pid %d] LOADEXEC va=0x%lx\n", p->pid, aligned_va);
      printf("[pid %d] RESIDENT va=0x%lx seq=%d\n", p->pid, aligned_va, p->seq_num++);
      uint64 pa = walkaddr(pagetable, aligned_va);
      return pa;
    }
  }

  return 0;
}

int
ismapped(pagetable_t pagetable, uint64 va)
{
  pte_t *pte = walk(pagetable, va, 0);
  if(pte == 0) {
    return 0;
  }
  if(*pte & PTE_V) {
    return 1;
  }
  return 0;
}

int
get_memstat(struct proc *p, uint64 user_addr)
{
  struct proc_mem_stat stat;
  uint64 va;
  int page_count = 0;
  pte_t *pte;

  stat.pid = p->pid;
  stat.num_pages_total = 0;
  stat.num_resident_pages = p->mem_count;
  stat.num_swapped_pages = 0;
  stat.next_fifo_seq = p->seq_num;

  va = 0;
  while(va < p->sz && page_count < MAX_PAGES_INFO) {
    stat.num_pages_total++;

    stat.pages[page_count].va = va;
    stat.pages[page_count].state = UNMAPPED;
    stat.pages[page_count].is_dirty = 0;
    stat.pages[page_count].seq = 0;
    stat.pages[page_count].swap_slot = -1;

    pte = walk(p->pagetable, va, 0);
    if(pte != 0) {
      if(*pte & PTE_V) {
        stat.pages[page_count].state = RESIDENT;
        int i = 0;
        while(i < p->mem_count) {
          int idx = (p->fifo_start + i) % RSET_MAX_PAGES;
          if(p->pages_in_mem[idx] == va) {
            stat.pages[page_count].is_dirty = p->page_dirty[idx];
            stat.pages[page_count].seq = p->seq_num - p->mem_count + i;
            break;
          }
          i++;
        }
      } else if(*pte & PTE_S) {
        stat.pages[page_count].state = SWAPPED;
        stat.pages[page_count].swap_slot = PTE2SLOT(*pte);
        stat.pages[page_count].is_dirty = 1;
        stat.num_swapped_pages++;
      }
    }

    page_count++;
    va += PGSIZE;
  }

  while(va < p->sz) {
    stat.num_pages_total++;
    pte = walk(p->pagetable, va, 0);
    if(pte != 0 && (*pte & PTE_S) && !(*pte & PTE_V)) {
      stat.num_swapped_pages++;
    }
    va += PGSIZE;
  }

  if(copyout(p->pagetable, user_addr, (char*)&stat, sizeof(stat)) < 0) {
    return -1;
  }

  return 0;
}
