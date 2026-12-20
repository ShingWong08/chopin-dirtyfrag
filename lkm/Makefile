# Build dfroot.ko for POCO X3 GT (kernel 4.14.186, mt6893)
#
# Prerequisites:
#   KERNEL_SRC  — path to the prepared kernel source tree
#   CROSS_COMPILE — aarch64 cross-compiler prefix
#   ARCH=arm64
#
# Example (from WSL or Linux):
#   make KERNEL_SRC=/path/to/kernel CROSS_COMPILE=aarch64-linux-gnu- ARCH=arm64
#
# Before first build, prepare the kernel tree:
#   cd $KERNEL_SRC
#   make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- chopin_user_defconfig
#   make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- modules_prepare

obj-m := dfroot.o

KERNEL_SRC ?= $(error Set KERNEL_SRC to the chopin 4.14.186 kernel tree)

all:
	$(MAKE) -C $(KERNEL_SRC) M=$(PWD) ARCH=arm64 \
		CROSS_COMPILE=$(CROSS_COMPILE) modules

clean:
	$(MAKE) -C $(KERNEL_SRC) M=$(PWD) ARCH=arm64 clean
