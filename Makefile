SHELL := /bin/sh
CARGO := cargo
RUSTC := rustc
RUSTFMT := rustfmt
RUST_LLD = "$$($(RUSTC) --print target-libdir)/../bin/rust-lld"
ifneq ($(wildcard .tools/cargo/bin/cargo),)
export CARGO_HOME := $(CURDIR)/.tools/cargo
export RUSTUP_HOME := $(CURDIR)/.tools/rustup
CARGO := $(CARGO_HOME)/bin/cargo
RUSTC := $(CARGO_HOME)/bin/rustc
RUSTFMT := $(CARGO_HOME)/bin/rustfmt
export PATH := $(CARGO_HOME)/bin:$(PATH)
endif

.PHONY: build fmt test check arm64
build:
	$(CARGO) build --frozen --release
	mkdir -p bin
	cp target/release/cannotlah bin/cannotlah.new
	mv -f bin/cannotlah.new bin/cannotlah
	ln -sf ../cannotlah-dev bin/cannotlah-dev
	@./cannotlah-dev graph sync || echo "Warning: local code graph refresh failed" >&2

fmt:
	$(CARGO) fmt --all
	$(RUSTFMT) --edition 2024 targets/gl-mt3000/trace.rs targets/gl-mt3000/jail.rs targets/gl-mt3000/web-impact.rs targets/gl-mt3000/contain-probe.rs targets/gl-mt3000/cgi-launch.rs targets/gl-mt3000/fcgi-gate.rs targets/gl-mt3000/proxy-boundary.rs targets/gl-mt3000/ubus-broker-probe.rs targets/gl-mt3000/worker-filter.rs targets/gl-mt3000/worker-probe.rs targets/gl-mt3000/uhttpd-filter.rs targets/gl-mt3000/logread-filter.rs targets/gl-mt3000/kernel-hooks.rs targets/gl-mt3000/metadata-client-filter.rs

test: identity-test jail-unit sandbox-unit web-impact-build
	$(CARGO) test --frozen --all-targets

check: test build
	$(CARGO) fmt --all -- --check
	$(RUSTFMT) --edition 2024 --check targets/gl-mt3000/trace.rs targets/gl-mt3000/jail.rs targets/gl-mt3000/web-impact.rs targets/gl-mt3000/contain-probe.rs targets/gl-mt3000/cgi-launch.rs targets/gl-mt3000/fcgi-gate.rs targets/gl-mt3000/proxy-boundary.rs targets/gl-mt3000/ubus-broker-probe.rs targets/gl-mt3000/worker-filter.rs targets/gl-mt3000/worker-probe.rs targets/gl-mt3000/uhttpd-filter.rs targets/gl-mt3000/logread-filter.rs targets/gl-mt3000/kernel-hooks.rs targets/gl-mt3000/metadata-client-filter.rs targets/gl-mt3000/rpcd-config-overlay.rs targets/gl-mt3000/rpcd-auth-verifier.rs targets/gl-mt3000/rpcd-auth-shim.rs
	sh -n targets/gl-mt3000/glc-policy-test.sh
	sh -n targets/gl-mt3000/uhttpd-ucode-trial.sh
	sh -n targets/gl-mt3000/contain.sh
	sh -n targets/gl-mt3000/contain-remote.sh
	sh -n targets/gl-mt3000/contain-compat.sh
	sh -n targets/gl-mt3000/contain-compat-remote.sh
	sh -n targets/gl-mt3000/web-path.sh
	sh -n targets/gl-mt3000/web-path-live.sh
	sh -n targets/gl-mt3000/web-path-remote.sh
	sh -n targets/gl-mt3000/web-deploy.init
	sh -n targets/gl-mt3000/web-deploy.sh
	python3 -B -m unittest tests.test_web_deploy
	sh -n targets/gl-mt3000/web-boot-rollback.sh
	sh -n targets/gl-mt3000/factory-upload-device.sh
	sh -n targets/gl-mt3000/factory-upload-recovery.init
	sh -n targets/gl-mt3000/web-boot-switch-watchdog.sh
	sh -n targets/gl-mt3000/web-boot-recovery-guard.sh
	sh -n targets/gl-mt3000/web-boot-recovery.init
	sh -n targets/gl-mt3000/web-boot-prerequisites.sh
	sh -n targets/gl-mt3000/web-boot-prerequisites-remove.sh
	sh -n targets/gl-mt3000/web-boot-prerequisites-watchdog.sh
	sh -n targets/gl-mt3000/web-boot-prerequisites-trial-remote.sh
	python3 -B -m unittest tests.test_web_boot_prereq_trial
	sh -n targets/gl-mt3000/web-worker.sh
	sh -n targets/gl-mt3000/web-worker-recovered.sh
	sh -n targets/gl-mt3000/web-worker-live.sh
	sh -n targets/gl-mt3000/web-worker-stop.sh
	sh -n targets/gl-mt3000/route-rollback-trial.sh
	sh -n targets/gl-mt3000/route-rollback-trial-remote.sh
	sh -n targets/gl-mt3000/route-rollback-recover.sh
	sh -n targets/gl-mt3000/web-preflight.sh
	sh -n targets/gl-mt3000/web-rollback-trial.sh
	sh -n targets/gl-mt3000/web-rollback-trial-remote.sh
	sh -n targets/gl-mt3000/web-operational-switch.sh
	sh -n targets/gl-mt3000/web-operational-switch-remote.sh
	sh -n targets/gl-mt3000/web-operational-switch-recover.sh
	sh -n targets/gl-mt3000/web-luci-panel-off-check.sh
	sh -n targets/gl-mt3000/luci-block-trial.sh
	sh -n targets/gl-mt3000/luci-block-trial-remote.sh
	sh -n targets/gl-mt3000/luci-block-recover.sh
	sh -n targets/gl-mt3000/luci-block-deploy.sh
	sh -n targets/gl-mt3000/luci-block-deploy-remote.sh
	sh -n targets/gl-mt3000/luci-block-restore.sh
	sh -n targets/gl-mt3000/luci-block-deploy-crash.sh
	sh -n targets/gl-mt3000/luci-block-deploy-recover.sh
	sh -n targets/gl-mt3000/web-operational-bench.sh
	sh -n targets/gl-mt3000/web-operational-bench-remote.sh
	sh -n targets/gl-mt3000/edgerouter-status-trial.sh
	sh -n targets/gl-mt3000/web-procd-restart-remote.sh
	sh -n targets/gl-mt3000/firmware-metadata-trial.sh
	sh -n targets/gl-mt3000/uhttpd-trial.sh
	sh -n targets/gl-mt3000/uhttpd-trial-remote.sh
	sh -n targets/gl-mt3000/logread-confined-trial.sh
	sh -n targets/gl-mt3000/logread-confined-trial-remote.sh
	sh -n targets/gl-mt3000/firmware-verify.sh
	sh -n targets/gl-mt3000/firmware-verify-remote.sh
	sh -n targets/gl-mt3000/firmware-backup-readiness.sh
	sh -n targets/gl-mt3000/firmware-backup-readiness-remote.sh
	sh -n targets/gl-mt3000/rpcd-private-trial.sh
	sh -n targets/gl-mt3000/rpcd-private-trial-remote.sh
	sh -n targets/gl-mt3000/rpcd-confined-trial.sh
	sh -n targets/gl-mt3000/rpcd-confined-trial-remote.sh
	sh -n targets/gl-mt3000/web-path-start-remote.sh
	sh -n targets/gl-mt3000/web-path-runner.sh
	sh -n targets/gl-mt3000/web-trial-inventory.sh
	sh -n targets/gl-mt3000/proxy-boundary.sh
	sh -n targets/gl-mt3000/proxy-boundary-remote.sh
	sh -n targets/gl-mt3000/trace.sh
	sh -n targets/gl-mt3000/jail.sh
	sh -n targets/gl-mt3000/web-impact.sh
	sh -n targets/gl-mt3000/web-impact-remote.sh
	sh -n targets/gl-mt3000/sandbox.sh
	sh -n targets/gl-mt3000/repeated-observation.sh
	sh -n targets/gl-mt3000/inventory.sh
	bash -n targets/gl-mt3000/pilot.sh
	$(CARGO) clippy --frozen --all-targets -- -D warnings
	./bin/cannotlah validate-events < tests/fixtures/events.jsonl
	python3 -B tools/schema_checks.py

arm64:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl

.PHONY: smoke
smoke: build arm64
	sh targets/gl-mt3000/smoke.sh

.PHONY: identity-test trace-build trace-test
identity-test:
	mkdir -p target
	$(RUSTC) --edition 2024 --test targets/gl-mt3000/identity.rs -o target/identity-test
	./target/identity-test

trace-build:
	mkdir -p target
	$(RUSTC) --edition 2024 -Dwarnings -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl targets/gl-mt3000/trace.rs -o target/trace-test

trace-test: trace-build
	sh targets/gl-mt3000/trace.sh

.PHONY: evaluate
evaluate: build
	shasum -a 256 -c policies/examples/beryl-r1.sha256
	shasum -a 256 -c tests/fixtures/offline-audit/evaluation.sha256
	./bin/cannotlah profile < tests/fixtures/offline-audit/training.jsonl
	@set -e; read digest policy < policies/examples/beryl-r1.sha256; \
	for group in normal withheld gaps; do \
	    echo "$$group"; \
	    ./bin/cannotlah report "$$policy" "$$digest" < "tests/fixtures/offline-audit/$$group.jsonl"; \
	done

.PHONY: inventory
inventory:
	sh targets/gl-mt3000/inventory.sh

.PHONY: pilot
pilot: build trace-build
	sh targets/gl-mt3000/inventory.sh
	@rc=0; bash targets/gl-mt3000/pilot.sh || rc=$$?; \
	sh targets/gl-mt3000/inventory.sh || exit 1; exit $$rc

.PHONY: repeated-observation
repeated-observation: build trace-build
	$(CARGO) build --frozen --release --examples
	sh targets/gl-mt3000/inventory.sh
	@rc=0; sh targets/gl-mt3000/repeated-observation.sh || rc=$$?; \
	sh targets/gl-mt3000/inventory.sh || exit 1; exit $$rc

.PHONY: forwarding
forwarding: trace-build
	$(CARGO) run --frozen --release --example forward

.PHONY: jail-unit jail-build jail-test
jail-unit:
	mkdir -p target
	$(RUSTC) --edition 2024 --test targets/gl-mt3000/jail.rs -o target/jail-unit
	./target/jail-unit

jail-build:
	mkdir -p target
	$(RUSTC) --edition 2024 -Dwarnings -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl targets/gl-mt3000/jail.rs -o target/jail-test

jail-test: jail-unit jail-build
	sh targets/gl-mt3000/jail.sh

.PHONY: sandbox-unit sandbox-test
sandbox-unit:
	mkdir -p target
	$(RUSTC) --edition 2024 --test targets/gl-mt3000/trace.rs -o target/sandbox-unit
	./target/sandbox-unit sandbox::

sandbox-test: sandbox-unit trace-build
	sh targets/gl-mt3000/sandbox.sh

.PHONY: web-impact-build web-impact-test
web-impact-build:
	mkdir -p target
	$(RUSTC) --edition 2024 --test targets/gl-mt3000/web-impact.rs -o target/web-impact-unit
	./target/web-impact-unit
	$(RUSTC) --edition 2024 -Dwarnings -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl targets/gl-mt3000/web-impact.rs -o target/web-impact-cgi

web-impact-test: web-impact-build
	sh targets/gl-mt3000/web-impact.sh

.PHONY: contain-build contain-test
contain-build:
	mkdir -p target
	$(RUSTC) --edition 2024 -Dwarnings -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl targets/gl-mt3000/contain-probe.rs -o target/contain-probe

contain-test: contain-build
	sh targets/gl-mt3000/contain.sh

.PHONY: web-path-build web-path-test
.PHONY: web-preflight
web-preflight:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-web-preflight
	sh targets/gl-mt3000/web-preflight.sh

.PHONY: web-rollback-dry-run web-rollback-trial
web-rollback-dry-run:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-web-rollback-trial
	sh targets/gl-mt3000/web-rollback-trial.sh dry-run

web-rollback-trial:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-web-rollback-trial
	sh targets/gl-mt3000/web-rollback-trial.sh restore

.PHONY: web-operational-switch-trial
web-operational-switch-trial: web-path-build
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-web-rollback-trial --bin cannotlah-web-preflight
	sh targets/gl-mt3000/web-operational-switch.sh

.PHONY: web-operational-procd-trial
web-operational-procd-trial: web-path-build
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-web-rollback-trial --bin cannotlah-web-preflight
	sh targets/gl-mt3000/web-operational-switch.sh procd

.PHONY: web-operational-respawn-trial
web-operational-respawn-trial: web-path-build
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-web-rollback-trial --bin cannotlah-web-preflight
	sh targets/gl-mt3000/web-operational-switch.sh respawn

.PHONY: luci-block-trial
luci-block-trial:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-luci-restore
	sh targets/gl-mt3000/luci-block-trial.sh

.PHONY: luci-block-crash-trial luci-block-recover
luci-block-crash-trial:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-luci-restore
	sh targets/gl-mt3000/luci-block-trial.sh crash

luci-block-recover:
	sh targets/gl-mt3000/luci-block-recover.sh

.PHONY: luci-block-deploy luci-block-restore
luci-block-deploy:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-luci-restore
	$(CARGO) build --frozen --release --bin cannotlah-web-auth-smoke
	sh targets/gl-mt3000/luci-block-deploy.sh

luci-block-restore:
	sh targets/gl-mt3000/luci-block-restore.sh

.PHONY: luci-block-deploy-crash-trial luci-block-deploy-recover
luci-block-deploy-crash-trial:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-luci-restore
	sh targets/gl-mt3000/luci-block-deploy-crash.sh

luci-block-deploy-recover:
	sh targets/gl-mt3000/luci-block-deploy-recover.sh

.PHONY: web-operational-switch-prepare
web-operational-switch-prepare: web-path-build
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-web-rollback-trial --bin cannotlah-web-preflight
	sh targets/gl-mt3000/web-operational-switch.sh prepare

.PHONY: web-luci-panel-off-check
web-luci-panel-off-check:
	$(CARGO) build --frozen --release --bin cannotlah-web-auth-smoke
	sh targets/gl-mt3000/web-luci-panel-off-check.sh

.PHONY: web-operational-switch-crash-trial web-operational-switch-recover
web-operational-switch-crash-trial: web-path-build
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-web-rollback-trial --bin cannotlah-web-preflight
	sh targets/gl-mt3000/web-operational-switch.sh crash

web-operational-switch-recover:
	sh targets/gl-mt3000/web-operational-switch-recover.sh

.PHONY: web-operational-bench-factory web-operational-bench-confined
web-operational-bench-factory:
	sh targets/gl-mt3000/web-operational-bench.sh factory

web-operational-bench-confined:
	sh targets/gl-mt3000/web-operational-bench.sh confined

.PHONY: route-rollback-dry-run route-rollback-trial
route-rollback-dry-run:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-route-rollback-trial
	sh targets/gl-mt3000/route-rollback-trial.sh dry-run

route-rollback-trial:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-route-rollback-trial
	sh targets/gl-mt3000/route-rollback-trial.sh restore

.PHONY: route-rollback-recover
route-rollback-recover:
	sh targets/gl-mt3000/route-rollback-recover.sh

.PHONY: route-rollback-recover-enabled
route-rollback-recover-enabled:
	sh targets/gl-mt3000/route-rollback-recover.sh enabled

.PHONY: edgerouter-status-trial
edgerouter-status-trial:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-edgerouter-status-trial
	sh targets/gl-mt3000/edgerouter-status-trial.sh

.PHONY: firmware-metadata-trial
firmware-metadata-trial:
	$(RUSTC) --edition 2024 -Dwarnings -C opt-level=s -C panic=abort --crate-type staticlib --target aarch64-unknown-linux-musl targets/gl-mt3000/metadata-client-filter.rs -o target/libmetadata_client_filter.a
	$(RUST_LLD) -flavor gnu -m aarch64linux -shared -z relro -z now --whole-archive target/libmetadata_client_filter.a --no-whole-archive -o target/metadata-filter.so
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-firmware-metadata-trial
	sh targets/gl-mt3000/firmware-metadata-trial.sh

.PHONY: kernel-hooks-build
kernel-hooks-build:
	mkdir -p target
	$(RUSTC) --edition 2024 -Dwarnings -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl targets/gl-mt3000/kernel-hooks.rs -o target/kernel-hooks

.PHONY: uhttpd-trial-build
uhttpd-trial-build:
	mkdir -p target
	$(RUSTC) --edition 2024 -Dwarnings -C opt-level=s -C panic=abort -C relocation-model=pic --target aarch64-unknown-linux-musl --crate-type staticlib targets/gl-mt3000/uhttpd-filter.rs -o target/libcannotlah_uhttpd_filter.a
	$(RUST_LLD) -flavor gnu -m aarch64linux -shared --gc-sections -z relro -z now -u accept -u accept4 -o target/libcannotlah_uhttpd_filter.so target/libcannotlah_uhttpd_filter.a

.PHONY: logread-trial-build
logread-trial-build:
	mkdir -p target
	$(RUSTC) --edition 2024 -Dwarnings -C opt-level=s -C panic=abort -C relocation-model=pic --target aarch64-unknown-linux-musl --crate-type staticlib targets/gl-mt3000/logread-filter.rs -o target/libcannotlah_logread_filter.a
	$(RUST_LLD) -flavor gnu -m aarch64linux -shared --gc-sections -z relro -z now -u connect -u sendmsg -o target/libcannotlah_logread_filter.so target/libcannotlah_logread_filter.a

.PHONY: logread-confined-trial
logread-confined-trial: logread-trial-build
	sh targets/gl-mt3000/logread-confined-trial.sh

.PHONY: uhttpd-trial
uhttpd-trial: uhttpd-trial-build
	sh targets/gl-mt3000/uhttpd-trial.sh

.PHONY: uhttpd-trial-fail
uhttpd-trial-fail: uhttpd-trial-build
	sh targets/gl-mt3000/uhttpd-trial.sh fail

.PHONY: firmware-verify-trial
firmware-verify-trial:
	sh targets/gl-mt3000/firmware-verify.sh

.PHONY: firmware-verify-signed-trial
firmware-verify-signed-trial:
	sh targets/gl-mt3000/firmware-verify.sh signed

.PHONY: firmware-verify-tamper-trial
firmware-verify-tamper-trial:
	sh targets/gl-mt3000/firmware-verify.sh tamper

.PHONY: firmware-verify-staged-trial
firmware-verify-staged-trial:
	sh targets/gl-mt3000/firmware-verify.sh staged

.PHONY: firmware-factory-test-trial
firmware-factory-test-trial:
	sh targets/gl-mt3000/firmware-verify.sh factory-test

.PHONY: firmware-factory-keep-test-trial
firmware-factory-keep-test-trial:
	sh targets/gl-mt3000/firmware-verify.sh factory-test-keep

.PHONY: uhttpd-auth-baseline
uhttpd-auth-baseline:
	$(CARGO) build --frozen --release --bin cannotlah-web-auth-smoke
	./target/release/cannotlah-web-auth-smoke --uhttpd-baseline

.PHONY: firmware-backup-readiness
firmware-backup-readiness:
	sh targets/gl-mt3000/firmware-backup-readiness.sh

.PHONY: rpcd-private-trial
rpcd-private-trial:
	sh targets/gl-mt3000/rpcd-private-trial.sh

.PHONY: rpcd-confined-trial
rpcd-confined-trial: target/rpcd-config-overlay target/rpcd-auth-verifier target/rpcd-auth-shim.so uhttpd-trial-build
	sh targets/gl-mt3000/rpcd-confined-trial.sh

target/rpcd-config-overlay: targets/gl-mt3000/rpcd-config-overlay.rs
	mkdir -p target
	$(RUSTC) --edition 2024 -Dwarnings -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl $< -o $@

target/rpcd-auth-verifier: targets/gl-mt3000/rpcd-auth-verifier.rs
	mkdir -p target
	$(RUSTC) --edition 2024 -Dwarnings -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl $< -o $@

target/rpcd-auth-shim.so: targets/gl-mt3000/rpcd-auth-shim.rs targets/gl-mt3000/rpcd-auth-shim.map
	mkdir -p target
	$(RUSTC) --edition 2024 -Dwarnings --crate-type staticlib -C relocation-model=pic -C linker=rust-lld -C opt-level=s -C panic=abort --target aarch64-unknown-linux-musl $< -o target/rpcd-auth-shim.a
	$(RUST_LLD) -flavor gnu -shared --version-script=targets/gl-mt3000/rpcd-auth-shim.map -o $@ --whole-archive target/rpcd-auth-shim.a --no-whole-archive $$($(RUSTC) --target aarch64-unknown-linux-musl --print target-libdir)/self-contained/libunwind.a

web-path-build: logread-trial-build
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-web-boot-supervisor
	mkdir -p target
	$(RUSTC) --edition 2024 --test targets/gl-mt3000/cgi-launch.rs -o target/cgi-launch-unit
	./target/cgi-launch-unit
	$(RUSTC) --edition 2024 -Dwarnings -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl targets/gl-mt3000/cgi-launch.rs -o target/cgi-launch
	$(RUSTC) --edition 2024 -Dwarnings -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl targets/gl-mt3000/ubus-broker-probe.rs -o target/ubus-broker-probe
	$(RUSTC) --edition 2024 --test targets/gl-mt3000/worker-filter.rs -o target/worker-filter-unit
	./target/worker-filter-unit
	$(RUSTC) --edition 2024 -Dwarnings -C opt-level=s -C panic=abort --crate-type staticlib --target aarch64-unknown-linux-musl targets/gl-mt3000/worker-filter.rs -o target/libcannotlah_worker_filter.a
	$(RUST_LLD) -flavor gnu -m aarch64linux -shared --gc-sections -z relro -z now -u luaopen_cannotlah -u cannotlah_install -o target/libcannotlah_worker_filter.so target/libcannotlah_worker_filter.a
	$(RUSTC) --edition 2024 -Dwarnings -C opt-level=s -C panic=abort --crate-type staticlib --target aarch64-unknown-linux-musl targets/gl-mt3000/worker-probe.rs -o target/libcannotlah_worker_probe.a
	$(RUST_LLD) -flavor gnu -m aarch64linux -shared --gc-sections -z relro -z now -u luaopen_cannotlah_probe -u luaopen_panel_network_test -o target/libcannotlah_worker_probe.so target/libcannotlah_worker_probe.a
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-ubus-broker
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-fcgi-gate
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-firmware-stage
	$(RUSTC) --edition 2024 -Dwarnings -C opt-level=s -C panic=abort --crate-type staticlib --target aarch64-unknown-linux-musl targets/gl-mt3000/metadata-client-filter.rs -o target/libmetadata_client_filter.a
	$(RUST_LLD) -flavor gnu -m aarch64linux -shared -z relro -z now --whole-archive target/libmetadata_client_filter.a --no-whole-archive -o target/metadata-filter.so
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-firmware-metadata-trial
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-edgerouter-status-trial

web-path-test: web-path-build
	sh targets/gl-mt3000/web-path.sh

.PHONY: deploy deploy-status rollback uninstall
deploy: web-boot-bundle
	$(CARGO) build --frozen --release --bin cannotlah-web-auth-smoke
	python3 -B -m tools.web_deploy deploy

deploy-status:
	python3 -B -m tools.web_deploy status

rollback uninstall:
	python3 -B -m tools.web_deploy $@

.PHONY: factory-upload-install factory-upload-status factory-upload-rollback
factory-upload-install:
	python3 -B -m tools.factory_upload_device install

factory-upload-status:
	python3 -B -m tools.factory_upload_device status

factory-upload-rollback:
	python3 -B -m tools.factory_upload_device rollback


.PHONY: web-boot-bundle
web-boot-bundle: web-path-build
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-web-boot-verify --bin cannotlah-web-boot-prepare --bin cannotlah-web-boot-runner --bin cannotlah-web-boot-supervisor
	python3 -m unittest tests.test_web_boot_bundle
	python3 -m unittest tests.test_worker_init
	python3 -m unittest tests.test_panel_adapters
	python3 -m unittest tests.test_web_boot_init
	python3 -m unittest tests.test_web_boot_stage
	python3 -m unittest tests.test_extract_factory_nginx
	python3 tools/web_boot_bundle.py build
	python3 tools/web_boot_bundle.py verify

.PHONY: web-worker-test
web-worker-test:
	./cannotlah-dev test device nobody

.PHONY: web-worker-bus-test
web-worker-bus-test:
	./cannotlah-dev test device confined-bus

.PHONY: web-worker-confined-test
web-worker-confined-test:
	./cannotlah-dev test device confined

.PHONY: web-worker-failure-test
web-worker-failure-test:
	./cannotlah-dev test device confined-fail

.PHONY: web-worker-install-failure-test
web-worker-install-failure-test:
	./cannotlah-dev test device confined-install-fail

.PHONY: web-worker-stall-test
web-worker-stall-test:
	./cannotlah-dev test device confined-stall

.PHONY: web-worker-live
web-worker-live: web-path-build
	sh targets/gl-mt3000/web-worker-live.sh

.PHONY: web-worker-stop
web-worker-stop:
	sh targets/gl-mt3000/web-worker-stop.sh

.PHONY: web-worker-live-lang
web-worker-live-lang: web-path-build
	sh targets/gl-mt3000/web-worker-live.sh 1

.PHONY: web-worker-live-dns
web-worker-live-dns: web-path-build
	sh targets/gl-mt3000/web-worker-live.sh 0 1

.PHONY: web-worker-live-route
web-worker-live-route: web-path-build
	sh targets/gl-mt3000/web-worker-live.sh 0 0 0 1

.PHONY: proxy-boundary-build proxy-boundary-test
proxy-boundary-build:
	mkdir -p target
	$(RUSTC) --edition 2024 -Dwarnings -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl targets/gl-mt3000/proxy-boundary.rs -o target/proxy-boundary

proxy-boundary-test: proxy-boundary-build
	sh targets/gl-mt3000/proxy-boundary.sh

.PHONY: firmware-test firmware-vm
firmware-test: test firmware-vm

firmware-vm:
	$(CARGO) build --frozen --release --target aarch64-unknown-linux-musl --bin cannotlah-ubus-broker --bin cannotlah-fcgi-gate --bin cannotlah-web-boot-supervisor --example firmware_panel
	python3 -B tests/firmware/test_runner.py
	mkdir -p target/vm
	$(RUSTC) --edition 2024 -C linker=rust-lld -C opt-level=s -C panic=abort -C strip=symbols --target aarch64-unknown-linux-musl targets/gl-mt3000/cgi-launch.rs -o target/vm/glc
	$(RUSTC) --edition 2024 -Dwarnings -C opt-level=s -C panic=abort --crate-type staticlib --target aarch64-unknown-linux-musl targets/gl-mt3000/worker-filter.rs -o target/vm/filter.a
	$(RUST_LLD) -flavor gnu -m aarch64linux -shared --gc-sections -z relro -z now -u luaopen_cannotlah -u cannotlah_install -o target/vm/filter.so target/vm/filter.a
	swiftc -module-cache-path target/vm/modules tests/firmware/vm.swift -o target/vm/boot
	codesign -s - --entitlements tests/firmware/vm.plist -f target/vm/boot
	python3 tests/firmware/run.py

.PHONY: firmware-parity
firmware-parity: export REQUIRE_PARITY = 1
firmware-parity: firmware-test

.PHONY: verify verify-clean release coverage mutations gates
verify verify-clean release:
	python3 -B tools/verify.py $@

coverage:
	python3 -B tools/line_coverage.py

mutations:
	python3 -B tools/mutations.py

.PHONY: install-hooks verify-staged
install-hooks:
	python3 -B tools/install_hooks.py

verify-staged:
	.githooks/pre-commit

gates:
	python3 -B tools/repository.py
	python3 -B tools/regression.py
	python3 -B tools/test_workflow.py
	python3 -B tests/firmware/test_runner.py
	python3 -B -m unittest tests.test_web_boot_init
	python3 -B -m unittest tests.test_web_boot_stage
	python3 -B -m unittest tests.test_extract_factory_nginx
	python3 -B tools/test_gates.py
	python3 -B tools/test_repository.py
	python3 -B -m unittest tests.test_backlog_rules
	python3 -B -m unittest tests.test_cannotlah_dev tests.test_panel_trial
	python3 -B tools/recovery.py
