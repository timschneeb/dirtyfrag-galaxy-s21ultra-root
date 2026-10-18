# DirtyFrag stage-2 module build (SM-G998B/GXDH, 5.4.242-28575149).
# Usage (out-of-tree, recommended):
#   bash /home/tim/exploit/gxdh-build/gxdh-make.sh M=$PWD modules
obj-m += df_stager.o
obj-m += df_self_v4b.o
obj-m += df_perm_v6.o
obj-m += df_sel_lsm.o
obj-m += df_stage_lsm.o
obj-m += df_stage_perm.o

# GXDH: suppress CFI instrumentation for indirect calls (HZC2/GXDH-proven
# modules load without CFI instrumentation).
ccflags-y += -fno-sanitize=cfi

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) ARCH=arm64 LLVM=1 modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) ARCH=arm64 LLVM=1 clean

.PHONY: all clean
