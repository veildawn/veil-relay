.PHONY: build test check
build:
	cargo build --workspace --locked
test:
	cargo test --workspace --locked -- --test-threads=1
check:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	$(MAKE) test
