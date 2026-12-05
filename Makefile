SRC_DIR := ./src
SRC_FILES := $(shell find $(SRC_DIR) -name "*.rs")

mode=debug
ifeq ($(release),1)
    flag=--release
    mode=release
endif

arch := $(shell uname -m)
TARGET_FILE := target/$(arch)-unknown-linux-musl/$(mode)/rfor
version = $(shell grep -E ^version Cargo.toml | tr -d '"'| cut -d " " -f 3)

rfor: $(TARGET_FILE)

$(TARGET_FILE): $(SRC_FILES) Cargo.toml
	RUSTFLAGS='-C target-feature=+crt-static' cargo build $(flag) --target $(arch)-unknown-linux-musl

geoip.dat:
	wget https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat

geosite.dat:
	wget https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat

release: geoip.dat geosite.dat $(TARGET_FILE)
	export temp_dir=$(shell mktemp -d); \
	export artifact_name=rfor-$(version)-linux-$(arch)-$(mode); \
	mkdir -p $$temp_dir/$$artifact_name; \
	cp -a geoip.dat geosite.dat $$temp_dir/$$artifact_name; \
	cp -a conf/* $$temp_dir/$$artifact_name; \
	cp -a $(TARGET_FILE) $$temp_dir/$$artifact_name; \
	tar czf $$artifact_name.tar.gz -C $$temp_dir $$artifact_name; \
	rm -rf $$temp_dir

clean:
	@cargo clean
	@rm -f geoip.dat
	@rm -f geosite.dat

integration-test:
	cargo test --test integration linux_qemu_integration -- --ignored --nocapture

qemu-tests:
	cargo test --test integration qemu_all_suites -- --ignored --nocapture

docker-tests: qemu-tests

macos-app:
	./macos/RforProxy/build.sh

macos-release:
	./macos/RforProxy/release.sh

macos-test:
	cargo test --test integration macos_tart_integration -- --ignored --nocapture

soak-test:
	cargo test --test integration linux_qemu_soak -- --ignored --nocapture

.PHONY: rfor clean release integration-test qemu-tests docker-tests macos-app macos-release macos-test soak-test
