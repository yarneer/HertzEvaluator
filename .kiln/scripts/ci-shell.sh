#!/usr/bin/env bash
# Step shell for Kiln jobs. Kiln does not manage Rust, so rustup lives in the
# job's toolcache (CARGO_HOME, RUSTUP_HOME) and is installed on first use.
set -euo pipefail

# The runner's session has umask 0002. FileStore tests verify permissions, so
# use the 022 umask that developer machines and standard runners expect.
umask 022

# A runner host can pre-install Rust under ~/.kiln-rust to skip the download.
# HOME is a per-job directory here, so ask the account database for the real one.
host_rust="$(eval echo "~$(id -un)")/.kiln-rust"
if [[ -x "$host_rust/cargo/bin/rustup" ]]; then
  export CARGO_HOME="$host_rust/cargo" RUSTUP_HOME="$host_rust/rustup"
fi

export PATH="$CARGO_HOME/bin:$PATH"

if [[ ! -x "$CARGO_HOME/bin/rustup" ]]; then
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) host=x86_64-unknown-linux-gnu ;;
    Darwin/arm64) host=aarch64-apple-darwin ;;
    *) echo "unsupported runner: $(uname -s)/$(uname -m)" >&2; exit 1 ;;
  esac
  installer=$(mktemp -d)/rustup-init
  curl --proto '=https' --tlsv1.2 -sSfo "$installer" \
    "https://static.rust-lang.org/rustup/dist/$host/rustup-init"
  chmod +x "$installer"
  "$installer" -y --no-modify-path --profile minimal --default-toolchain none
fi

# Jobs share rustup-home and may start together. rustup does not lock it, and
# two installs at once leave a toolchain with components missing, which a later
# install reports as unchanged.
install_toolchain() {
  rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal \
    --component clippy --component rustfmt
}
has_components() {
  local installed
  installed="$(rustup component list --toolchain "$RUSTUP_TOOLCHAIN" --installed 2>/dev/null || true)"
  grep -q '^rust-std' <<<"$installed" &&
    grep -q '^clippy' <<<"$installed" &&
    grep -q '^rustfmt' <<<"$installed"
}
(
  if command -v flock >/dev/null; then
    mkdir -p "${RUSTUP_HOME:-$HOME/.rustup}"
    flock 9
  fi
  if ! rustup which --toolchain "$RUSTUP_TOOLCHAIN" cargo >/dev/null 2>&1 || ! has_components; then
    install_toolchain
    if ! rustup which --toolchain "$RUSTUP_TOOLCHAIN" cargo >/dev/null 2>&1 || ! has_components; then
      rustup toolchain uninstall "$RUSTUP_TOOLCHAIN" || true
      install_toolchain
    fi
  fi
) 9>>"${RUSTUP_HOME:-$HOME/.rustup}/.ci-install.lock"

exec bash --noprofile --norc -eo pipefail "$1"
