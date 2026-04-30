CC=i686-elf-gcc
AS=i686-elf-as
RELEASE_VERSION ?= dev-$(shell date -u +%Y%m%d-%H%M%S)

.PHONY: all kernel.bin check-boot os.iso run run-serial run-gfx probe-gfx smoke smoke-verbose release-preflight release-bundle phase10-closeout env-check installer-dryrun installer-usb clean

all: os.iso

kernel.bin:
	$(AS) src/boot.s -o boot.o
	@command -v xxd >/dev/null 2>&1 || (echo "ERROR: xxd is required to build splash asset header"; exit 1)
	xxd -i assets/boot_splash.ppm > src/boot_splash.h
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/serial.c     -o serial.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/audit.c      -o audit.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/cap.c        -o cap.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/vmm.c        -o vmm.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/sched.c      -o sched.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/mempressure.c -o mempressure.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/ai_infer.c   -o ai_infer.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/ai_telemetry.c -o ai_telemetry.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/trust.c      -o trust.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/sandbox.c    -o sandbox.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/crypto_stub.c -o crypto_stub.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/keymgr.c     -o keymgr.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/integrity.c  -o integrity.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/heal.c       -o heal.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/immutfs.c    -o immutfs.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/ai_security.c -o ai_security.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/syscall.c    -o syscall.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/uaccess.c    -o uaccess.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/ipc.c        -o ipc.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/update.c     -o update.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/compositor.c -o compositor.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/driver.c     -o driver.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/session.c    -o session.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/hcd.c        -o hcd.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/platform.c   -o platform.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/apprt.c      -o apprt.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/devlink.c    -o devlink.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/hybrid.c     -o hybrid.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/ecosystem.c  -o ecosystem.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/perfmgr.c    -o perfmgr.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/devx.c       -o devx.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/uix.c        -o uix.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/assistant.c  -o assistant.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/ai_privacy.c -o ai_privacy.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/fs_obj.c     -o fs_obj.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/fs_journal.c -o fs_journal.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/fs.c         -o fs.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/fs_snap.c    -o fs_snap.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/mm_policy.c  -o mm_policy.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/netserv.c    -o netserv.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/ai_learn.c   -o ai_learn.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/hal.c        -o hal.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/elfload.c    -o elfload.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/usermode.c   -o usermode.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/gdt.c        -o gdt.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/tss.c        -o tss.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/idt.c        -o idt.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/irq.c        -o irq.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/pit.c        -o pit.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/syscall_entry.S -o syscall_entry.o
	$(CC) -ffreestanding -Wall -Wextra -Isrc -c src/kernel.c     -o kernel.o
	$(CC) -T src/linker.ld -o kernel.bin -ffreestanding -nostdlib \
		boot.o serial.o audit.o cap.o vmm.o sched.o mempressure.o \
		ai_infer.o ai_telemetry.o trust.o sandbox.o crypto_stub.o keymgr.o integrity.o heal.o immutfs.o ai_security.o syscall.o uaccess.o ipc.o update.o compositor.o driver.o session.o hcd.o platform.o apprt.o devlink.o hybrid.o ecosystem.o perfmgr.o devx.o uix.o assistant.o ai_privacy.o fs_obj.o fs_journal.o fs.o fs_snap.o mm_policy.o netserv.o ai_learn.o hal.o elfload.o usermode.o kernel.o \
		gdt.o tss.o idt.o irq.o pit.o syscall_entry.o

check-boot: kernel.bin
	@grub-file --is-x86-multiboot kernel.bin || \
		(echo "ERROR: kernel.bin is not Multiboot-compliant"; exit 1)
	@echo "Multiboot header check: PASS"

os.iso: check-boot
	mkdir -p iso/boot
	cp kernel.bin iso/boot/kernel.bin
	grub-mkrescue -o os.iso iso

run: os.iso
	qemu-system-x86_64 -cdrom os.iso -vga std

run-serial: os.iso
	qemu-system-x86_64 -cdrom os.iso -vga std -serial file:serial.log

run-gfx: os.iso
	qemu-system-x86_64 -cdrom os.iso -vga vmware -serial file:serial.log

probe-gfx: os.iso
	@set -e; \
	for vga in std vmware virtio qxl cirrus; do \
		rm -f serial.log; \
		timeout 10s qemu-system-x86_64 -cdrom os.iso -vga $$vga -display none -no-reboot -serial file:serial.log -monitor none >/dev/null 2>&1 || true; \
		fb_line=$$(grep -m1 "\[FB\]" serial.log || true); \
		echo "$$vga => $${fb_line:-no-fb-marker}"; \
	done

smoke: os.iso
	@rm -f serial.log
	@timeout 25s qemu-system-x86_64 -cdrom os.iso -display none -no-reboot -serial file:serial.log -monitor none >/dev/null 2>&1 || true
	@[ -s serial.log ] || timeout 25s qemu-system-x86_64 -cdrom os.iso -display none -no-reboot -serial file:serial.log -monitor none >/dev/null 2>&1 || true
	@grep -q "Paradise Kumul booting" serial.log
	@grep -q "\[SELFTEST\] cap: PASS" serial.log
	@grep -q "\[SELFTEST\] vmm: PASS" serial.log
	@grep -q "\[SELFTEST\] sched: PASS" serial.log
	@grep -q "\[SELFTEST\] session: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-update: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] proc-mem-isolation: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-uaccess-invalid: PASS" serial.log
	@grep -q "\[SELFTEST\] cross-proc-mem-reject: PASS" serial.log
	@grep -q "\[SELFTEST\] cross-proc-stress: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-uaccess-fuzz: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-caller-pid: PASS" serial.log
	@grep -q "\[SELFTEST\] sched-irq-context: PASS" serial.log
	@grep -q "\[SELFTEST\] sched-single-running: PASS" serial.log
	@grep -q "\[SELFTEST\] sched-pid-coherence: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-endpoint: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-update-endpoint: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-immut-status: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-replay-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-audit-detail: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-telemetry: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-telemetry: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-anomaly: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-response: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-decay: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-selective-contain: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-scope-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-policy-intensity: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-policy-cooldown: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-adaptive-cooldown: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-adaptive-caps: PASS" serial.log
	@grep -q "\[SELFTEST\] zero-trust-attest: PASS" serial.log
	@grep -q "\[SELFTEST\] zero-trust-ttl: PASS" serial.log
	@grep -q "\[SELFTEST\] zero-trust-stateflow: PASS" serial.log
	@grep -q "\[SELFTEST\] zero-trust-enforce: PASS" serial.log
	@grep -q "\[SELFTEST\] sandbox-strict: PASS" serial.log
	@grep -q "\[SELFTEST\] enc-memstore: PASS" serial.log
	@grep -q "\[SELFTEST\] self-heal: PASS" serial.log
	@grep -q "\[SELFTEST\] immutable-core: PASS" serial.log
	@grep -q "\[SELFTEST\] driver-supervisor: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-ecosystem: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-ecosystem: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-ecosys-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-ecosys-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] platform-detect: PASS" serial.log
	@grep -q "\[SELFTEST\] apprt-lifecycle: PASS" serial.log
	@grep -q "\[SELFTEST\] devlink-continuity: PASS" serial.log
	@grep -q "\[SELFTEST\] hybrid-placement: PASS" serial.log
	@grep -q "\[SELFTEST\] perf-boot: PASS" serial.log
	@grep -q "\[SELFTEST\] perf-ram: PASS" serial.log
	@grep -q "\[SELFTEST\] perf-sched: PASS" serial.log
	@grep -q "\[SELFTEST\] perf-ai-tune: PASS" serial.log
	@grep -q "\[SELFTEST\] perf-energy: PASS" serial.log
	@grep -q "\[SELFTEST\] devx-sdk: PASS" serial.log
	@grep -q "\[SELFTEST\] devx-framework: PASS" serial.log
	@grep -q "\[SELFTEST\] devx-pkgmgr: PASS" serial.log
	@grep -q "\[SELFTEST\] devx-api: PASS" serial.log
	@grep -q "\[SELFTEST\] devx-compat: PASS" serial.log
	@grep -q "\[SELFTEST\] uix-adaptive: PASS" serial.log
	@grep -q "\[SELFTEST\] uix-multimodal: PASS" serial.log
	@grep -q "\[SELFTEST\] uix-layout: PASS" serial.log
	@grep -q "\[SELFTEST\] uix-accessibility: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-uix: PASS" serial.log
	@grep -q "\[SELFTEST\] upd-bg-live: PASS" serial.log
	@grep -q "\[SELFTEST\] upd-modular: PASS" serial.log
	@grep -q "\[SELFTEST\] upd-rollback: PASS" serial.log
	@grep -q "\[SELFTEST\] upd-ai-gate: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-upd9: PASS" serial.log
	@grep -q "\[SELFTEST\] assistant-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-assistant: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-privacy: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-object: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-journal: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-recovery: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-persist: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-crash-replay: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-journal-compact: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-syscall-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-tail-corrupt: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-ipc: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-ipc-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-ipc-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-cow-snapshot: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-cow-clone: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-merkle-verify: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-per-file-key: PASS" serial.log
	@grep -q "\[SELFTEST\] mm-guard-pages: PASS" serial.log
	@grep -q "\[SELFTEST\] mm-wxpolicy: PASS" serial.log
	@grep -q "\[SELFTEST\] mm-pressure-levels: PASS" serial.log
	@grep -q "\[SELFTEST\] mm-reclaim-contract: PASS" serial.log
	@grep -q "\[SELFTEST\] mm-telemetry-feed: PASS" serial.log
	@grep -q "\[SELFTEST\] net-cap-socket: PASS" serial.log
	@grep -q "\[SELFTEST\] net-flow-denied: PASS" serial.log
	@grep -q "\[SELFTEST\] net-send-recv: PASS" serial.log
	@grep -q "\[SELFTEST\] net-rate-limit: PASS" serial.log
	@grep -q "\[SELFTEST\] net-privacy-gate: PASS" serial.log
	@grep -q "\[SELFTEST\] net-ipc: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-learn-sequence: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-prelaunch-predict: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-notif-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-learn-optout: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-learn-budget: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-device-cap: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-irq-dispatch: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-timer-tick: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-sleep: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-dma-buffer: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-ipc: PASS" serial.log
	@grep -q "\[SELFTEST\] elf-validate: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-exec: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-as-teardown: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-status: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-ipc: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-ipc-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-ipc-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-ipc-audit: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-ipc-delta: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-syscall: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-syscall-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-syscall-policy: PASS" serial.log	@grep -q "\[SELFTEST\] usermode-syscall-audit: PASS" serial.log	@grep -q "\[SELFTEST\] usermode-syscall-audit: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-deny-observe: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-suspend: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-suspend-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-resume: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-resume-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-exit: PASS" serial.log
	@grep -Eq "\\[USERMODE\\].*launches=[1-9][0-9]*" serial.log
	@grep -Eq "\\[USERMODE\\].*denied=[1-9][0-9]*" serial.log
	@grep -Eq "\\[USERMODE\\].*exits=[1-9][0-9]*" serial.log
	@grep -Eq "\\[USERMODE\\].*active=0" serial.log
	@grep -Eq "\\[USERMODE-IPC\\].*calls=[1-9][0-9]*" serial.log
	@grep -Eq "\\[USERMODE-IPC\\].*authfail=[1-9][0-9]*" serial.log
	@grep -Eq "\\[IPC-STATS\\].*replay=[1-9][0-9]*" serial.log
	@grep -Eq "\\[FSCOW\\].*snaps=[1-9][0-9]*" serial.log
	@grep -Eq "\\[MMPOL\\].*guard_blk=[0-9]*" serial.log
	@grep -Eq "\\[NETSERV\\].*flows=[1-9][0-9]*" serial.log
	@grep -Eq "\\[AI-LEARN\\].*seqs=[1-9][0-9]*" serial.log
	@grep -Eq "\\[HAL\\].*ticks=[1-9][0-9]*" serial.log

smoke-verbose: os.iso
	@rm -f serial.log
	@timeout 25s qemu-system-x86_64 -cdrom os.iso -display none -no-reboot -serial file:serial.log -monitor none >/dev/null 2>&1 || true
	@[ -s serial.log ] || timeout 25s qemu-system-x86_64 -cdrom os.iso -display none -no-reboot -serial file:serial.log -monitor none >/dev/null 2>&1 || true
	@grep -q "Paradise Kumul booting" serial.log
	@grep -q "\[SELFTEST\] cap: PASS" serial.log
	@grep -q "\[SELFTEST\] vmm: PASS" serial.log
	@grep -q "\[SELFTEST\] sched: PASS" serial.log
	@grep -q "\[SELFTEST\] session: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-update: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] proc-mem-isolation: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-uaccess-invalid: PASS" serial.log
	@grep -q "\[SELFTEST\] cross-proc-mem-reject: PASS" serial.log
	@grep -q "\[SELFTEST\] cross-proc-stress: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-uaccess-fuzz: PASS" serial.log
	@grep -q "\[SELFTEST\] sched-single-running: PASS" serial.log
	@grep -q "\[SELFTEST\] sched-pid-coherence: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-caller-pid: PASS" serial.log
	@grep -q "\[SELFTEST\] sched-irq-context: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-endpoint: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-update-endpoint: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-immut-status: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-replay-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-audit-detail: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-telemetry: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-telemetry: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-anomaly: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-response: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-decay: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-selective-contain: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-scope-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-policy-intensity: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-policy-cooldown: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-adaptive-cooldown: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-adaptive-caps: PASS" serial.log
	@grep -q "\[SELFTEST\] zero-trust-attest: PASS" serial.log
	@grep -q "\[SELFTEST\] zero-trust-ttl: PASS" serial.log
	@grep -q "\[SELFTEST\] zero-trust-stateflow: PASS" serial.log
	@grep -q "\[SELFTEST\] zero-trust-enforce: PASS" serial.log
	@grep -q "\[SELFTEST\] sandbox-strict: PASS" serial.log
	@grep -q "\[SELFTEST\] enc-memstore: PASS" serial.log
	@grep -q "\[SELFTEST\] self-heal: PASS" serial.log
	@grep -q "\[SELFTEST\] immutable-core: PASS" serial.log
	@grep -q "\[SELFTEST\] driver-supervisor: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-ecosystem: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-ecosystem: PASS" serial.log
	@grep -q "\[SELFTEST\] syscall-ecosys-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-ecosys-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] platform-detect: PASS" serial.log
	@grep -q "\[SELFTEST\] apprt-lifecycle: PASS" serial.log
	@grep -q "\[SELFTEST\] devlink-continuity: PASS" serial.log
	@grep -q "\[SELFTEST\] hybrid-placement: PASS" serial.log
	@grep -q "\[SELFTEST\] perf-boot: PASS" serial.log
	@grep -q "\[SELFTEST\] perf-ram: PASS" serial.log
	@grep -q "\[SELFTEST\] perf-sched: PASS" serial.log
	@grep -q "\[SELFTEST\] perf-ai-tune: PASS" serial.log
	@grep -q "\[SELFTEST\] perf-energy: PASS" serial.log
	@grep -q "\[SELFTEST\] devx-sdk: PASS" serial.log
	@grep -q "\[SELFTEST\] devx-framework: PASS" serial.log
	@grep -q "\[SELFTEST\] devx-pkgmgr: PASS" serial.log
	@grep -q "\[SELFTEST\] devx-api: PASS" serial.log
	@grep -q "\[SELFTEST\] devx-compat: PASS" serial.log
	@grep -q "\[SELFTEST\] uix-adaptive: PASS" serial.log
	@grep -q "\[SELFTEST\] uix-multimodal: PASS" serial.log
	@grep -q "\[SELFTEST\] uix-layout: PASS" serial.log
	@grep -q "\[SELFTEST\] uix-accessibility: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-uix: PASS" serial.log
	@grep -q "\[SELFTEST\] upd-bg-live: PASS" serial.log
	@grep -q "\[SELFTEST\] upd-modular: PASS" serial.log
	@grep -q "\[SELFTEST\] upd-rollback: PASS" serial.log
	@grep -q "\[SELFTEST\] upd-ai-gate: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-upd9: PASS" serial.log
	@grep -q "\[SELFTEST\] assistant-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] ipc-assistant: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-privacy: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-object: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-journal: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-recovery: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-persist: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-crash-replay: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-journal-compact: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-syscall-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-tail-corrupt: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-ipc: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-ipc-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-write-ipc-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-cow-snapshot: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-cow-clone: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-merkle-verify: PASS" serial.log
	@grep -q "\[SELFTEST\] fs-per-file-key: PASS" serial.log
	@grep -q "\[SELFTEST\] mm-guard-pages: PASS" serial.log
	@grep -q "\[SELFTEST\] mm-wxpolicy: PASS" serial.log
	@grep -q "\[SELFTEST\] mm-pressure-levels: PASS" serial.log
	@grep -q "\[SELFTEST\] mm-reclaim-contract: PASS" serial.log
	@grep -q "\[SELFTEST\] mm-telemetry-feed: PASS" serial.log
	@grep -q "\[SELFTEST\] net-cap-socket: PASS" serial.log
	@grep -q "\[SELFTEST\] net-flow-denied: PASS" serial.log
	@grep -q "\[SELFTEST\] net-send-recv: PASS" serial.log
	@grep -q "\[SELFTEST\] net-rate-limit: PASS" serial.log
	@grep -q "\[SELFTEST\] net-privacy-gate: PASS" serial.log
	@grep -q "\[SELFTEST\] net-ipc: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-learn-sequence: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-prelaunch-predict: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-notif-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-learn-optout: PASS" serial.log
	@grep -q "\[SELFTEST\] ai-learn-budget: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-device-cap: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-irq-dispatch: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-timer-tick: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-sleep: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-dma-buffer: PASS" serial.log
	@grep -q "\[SELFTEST\] hal-ipc: PASS" serial.log
	@grep -q "\[SELFTEST\] elf-validate: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-exec: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-as-teardown: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-status: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-ipc: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-ipc-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-ipc-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-ipc-audit: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-ipc-delta: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-syscall: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-syscall-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-syscall-policy: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-deny-observe: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-suspend: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-suspend-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-resume: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-resume-negative: PASS" serial.log
	@grep -q "\[SELFTEST\] usermode-exit: PASS" serial.log
	@grep -Eq "\\[USERMODE\\].*launches=[1-9][0-9]*" serial.log
	@grep -Eq "\\[USERMODE\\].*denied=[1-9][0-9]*" serial.log
	@grep -Eq "\\[USERMODE\\].*exits=[1-9][0-9]*" serial.log
	@grep -Eq "\\[USERMODE\\].*active=0" serial.log
	@grep -Eq "\\[USERMODE-IPC\\].*calls=[1-9][0-9]*" serial.log
	@grep -Eq "\\[USERMODE-IPC\\].*authfail=[1-9][0-9]*" serial.log
	@grep -Eq "\\[IPC-STATS\\].*replay=[1-9][0-9]*" serial.log
	@grep -Eq "\\[IPC-STATS\\].*authfail=[1-9][0-9]*" serial.log
	@grep -Eq "\\[AI-TELEM\\].*events=[1-9][0-9]*" serial.log
	@grep -Eq "\\[AI-TELEM\\].*drops=0" serial.log
	@grep -Eq "\\[AI-SEC\\].*tier=[1-2]" serial.log
	@grep -Eq "\\[AI-SEC\\].*scope=(3[0-1]|[1-2][0-9]|[1-9])" serial.log
	@grep -Eq "\\[AI-SEC\\].*policy=[0-3]" serial.log
	@grep -Eq "\\[AI-SEC-POL\\].*replay-tier=[0-2].*auth-tier=[0-2]" serial.log
	@grep -Eq "\\[AI-SEC\\].*decay\\(c->t/t->o\\)=[1-9][0-9]*/[1-9][0-9]*" serial.log
	@grep -Eq "\\[AI-SEC\\].*scopes\\(s/u/a\\)=[1-9][0-9]*/[0-9][0-9]*/[1-9][0-9]*" serial.log
	@grep -Eq "\\[AI-SEC\\].*adapt\\(\\+/-\\)=[1-9][0-9]*/[1-9][0-9]*" serial.log
	@grep -Eq "\\[ZT\\].*checks=[1-9][0-9]*.*denied=[1-9][0-9]*" serial.log
	@grep -Eq "\\[SANDBOX\\].*checks=[1-9][0-9]*.*denied=[1-9][0-9]*" serial.log
	@grep -Eq "\\[CRYPTO\\].*rotations=[1-9][0-9]*.*wrap=[1-9][0-9]*.*fail=[1-9][0-9]*" serial.log
	@grep -Eq "\\[HEAL\\].*detects=[1-9][0-9]*.*repair=[1-9][0-9]*.*rejoin=[1-9][0-9]*" serial.log
	@grep -Eq "\\[IMMUT\\].*denied=[1-9][0-9]*.*overlay=[1-9][0-9]*.*rollback=[1-9][0-9]*" serial.log
	@grep -Eq "\\[DRVSUPR\\].*fault=[1-9][0-9]*.*quar=[1-9][0-9]*" serial.log
	@grep -Eq "\\[PLATFORM\\].*class=[1-4].*compute=[1-9][0-9]*" serial.log
	@grep -Eq "\\[APPRT\\].*launched=[1-9][0-9]*.*migrated=[1-9][0-9]*" serial.log
	@grep -Eq "\\[DEVLINK\\].*created=[1-9][0-9]*.*migrations=[1-9][0-9]*" serial.log
	@grep -Eq "\\[HYBRID\\].*sched=[1-9][0-9]*.*local=[1-9][0-9]*.*cloud=[1-9][0-9]*" serial.log
	@grep -Eq "\\[ECOPOL\\].*hybrid-thr=[1-9][0-9]*.*mode=[0-1].*d/m/w/i=[1-9][0-9]*/[1-9][0-9]*/[1-9][0-9]*/[1-9][0-9]*" serial.log
	@grep -Eq "\\[PERF\\].*fast=1.*ram=[0-2]?[0-9].*cpu=(100|[7-9][0-9]).*gpu=(100|[7-9][0-9]).*ai=[1-9][0-9]*.*freq=[1-9][0-9]*.*saver=[0-1]" serial.log
	@grep -Eq "\\[DEVX\\].*sdk=1.*bundles=[1-9][0-9]*.*pkg\\(i/u/r\\)=[1-9][0-9]*/[1-9][0-9]*/[1-9][0-9]*.*api\\(reg/calls/adapt\\)=[1-9][0-9]*/[1-9][0-9]*/[1-9][0-9]*.*compat\\(l/w/b\\)=[1-9][0-9]*/[1-9][0-9]*/[0-9][0-9]*" serial.log
	@grep -Eq "\\[UIX\\].*adaptive=[0-1].*profile=[0-2].*switch=[1-9][0-9]*.*input\\(g/v/c\\)=[1-9][0-9]*/[1-9][0-9]*/[1-9][0-9]*.*layout\\(apply/custom\\)=[1-9][0-9]*/[1-9][0-9]*.*a11y\\(pass/check/assist\\)=[1-9][0-9]*/[1-9][0-9]*/[1-9][0-9]*" serial.log
	@grep -Eq "\\[UPD9\\].*bg\\(total/live/fail\\)=[1-9][0-9]*/[1-9][0-9]*/[1-9][0-9]*.*modular=[1-9][0-9]*.*rollback=[1-9][0-9]*.*ai\\(pass/fail\\)=[1-9][0-9]*/[1-9][0-9]*" serial.log
	@grep -Eq "\\[ASSISTANT\\].*approved=[1-9][0-9]*.*denied=[1-9][0-9]*.*executed=[1-9][0-9]*" serial.log
	@grep -Eq "\\[AI-PRIV\\].*checks=[1-9][0-9]*.*raw=[1-9][0-9]*.*optout=[1-9][0-9]*" serial.log
	@grep -Eq "\\[FS\\].*obj=[1-9][0-9]*.*replay=[1-9][0-9]*" serial.log
	@grep -Eq "\\[FSW\\].*persist=1.*reject=1.*size=[1-9][0-9]*" serial.log
	@grep -Eq "\\[FSWSC\\].*inval=1.*auth=1" serial.log
	@grep -Eq "\\[FSWTAIL\\].*reject=1.*preserve=1" serial.log
	@grep -Eq "\\[FSWIPC\\].*badpayload=[1-9][0-9]*.*replay=[1-9][0-9]*" serial.log
	@grep -Eq "\\[FSWIPCPOL\\].*authfail=[1-9][0-9]*" serial.log
	@grep -Eq "\\[FS2\\].*(compact|retain|rejected|corrupt|trunc)=[1-9][0-9]*" serial.log
	@grep -Eq "\\[FSCOW\\].*snaps=[1-9][0-9]*" serial.log
	@grep -Eq "\\[MMPOL\\].*guard_blk=[0-9]*" serial.log
	@grep -Eq "\\[NETSERV\\].*flows=[1-9][0-9]*" serial.log
	@grep -Eq "\\[AI-LEARN\\].*seqs=[1-9][0-9]*" serial.log
	@grep -Eq "\\[HAL\\].*ticks=[1-9][0-9]*" serial.log
	@echo "Smoke test verbose: PASS"
	@echo "--- Marker lines ---"
	@grep -n "Paradise Kumul booting\|Self-test summary\|\[SELFTEST\]\|\[IPC-STATS\]\|\[AI-TELEM\]\|\[AI-SEC\]\|\[AI-SEC-POL\]\|\[ZT\]\|\[SANDBOX\]\|\[CRYPTO\]\|\[HEAL\]\|\[IMMUT\]\|\[DRVSUPR\]\|\[PLATFORM\]\|\[APPRT\]\|\[DEVLINK\]\|\[HYBRID\]\|\[ECOPOL\]\|\[PERF\]\|\[DEVX\]\|\[UIX\]\|\[UPD9\]\|\[ASSISTANT\]\|\[AI-PRIV\]|\[FS\]" serial.log

release-preflight: smoke
	@sha256sum kernel.bin > kernel.bin.sha256
	@sha256sum os.iso > os.iso.sha256
	@sha256sum -c kernel.bin.sha256 >/dev/null
	@sha256sum -c os.iso.sha256 >/dev/null
	@echo "Release preflight: PASS"

release-bundle: release-preflight
	@bash scripts/release_bundle.sh --version "$(RELEASE_VERSION)"

phase10-closeout: env-check release-bundle
	@echo "Phase 10 closeout: PASS"

env-check:
	@bash scripts/env_check.sh

installer-dryrun: os.iso
	@bash scripts/install_iso.sh --device "$(DEVICE)" --iso os.iso

installer-usb: os.iso
	@bash scripts/install_iso.sh --device "$(DEVICE)" --iso os.iso --yes

clean:
	rm -rf *.o *.bin *.iso iso/boot/kernel.bin
