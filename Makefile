# Builds the macOS app and copies it to /Applications, in place of the copy already there.
#
#   make install                                   signed with the Apple Development certificate of the keychain, ad hoc if none
#   make install CODESIGN_IDENTITY="..."           signed with this identity of the keychain (macos/README.md), "-" for ad hoc
#   make install INSTALL_DIR="$HOME/Applications"  in another folder

INSTALL_DIR ?= /Applications
# The hash of the first valid one, as codesign refuses a name that several certificates have.
CODESIGN_IDENTITY ?= $(shell security find-identity -v -p codesigning | awk '/"Apple Development: / { print $$2; exit }')

built := macos/build/SealDrive.app
installed = $(INSTALL_DIR)/SealDrive.app

.PHONY: help install

help:
	@echo "make install    build the macOS app and copy it to $(INSTALL_DIR)"

# Copied next to the old app first: a copy that fails leaves the old one in place.
install:
	@if pgrep -f "^$(installed)/Contents/MacOS/" >/dev/null; then echo "error: quit SealDrive first" >&2; exit 1; fi
	@identity="$(CODESIGN_IDENTITY)"; [ "$${identity:--}" != - ] || echo "warning: ad hoc signature: 1Password won't fill passwords (macos/README.md)" >&2
	CODESIGN_IDENTITY="$(CODESIGN_IDENTITY)" ./macos/build-app.sh
	mkdir -p "$(INSTALL_DIR)"
	rm -rf "$(installed).new"
	ditto "$(built)" "$(installed).new"
	codesign --verify --strict "$(installed).new"
	rm -rf "$(installed)"
	mv "$(installed).new" "$(installed)"
	@echo "Installed $(installed)"
