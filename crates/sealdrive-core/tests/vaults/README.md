# Reference vaults

Vaults with test data only, kept as they were written. `tests/reference.rs` checks that the current code still opens them
with each unlock method, reads every version of every file, changes them, migrates them, and goes on with what a device had
left. The web tests open them in a browser too.

If a test fails, the code can't read the vaults that exist any more: the code is wrong. **Never change, delete or make again a
vault that is here.** Every change to the storage must be backward compatible
([rules](../../../../docs/storage-format.md#compatibility)).

| Name | Made by | Content |
|---|---|---|
| `v1` | A development version, with format 1 | Two devices, two keys, a chunk list, conflicts, a recycle bin, removed versions, a purged file, checkpoints and unmerged logs |

Each folder has:

- `vault/`: the storage. The password is `reference password é`, and the passkey is in `tests/reference.rs`.
- `recovery.txt`: the recovery words.
- `device/`: the local state of the device `Mac`, with an interrupted save and a text that waits for the next unlock. `~`
  replaces `/` in the names.
- `content.txt`: what a user sees in the vault.
- `time.txt`: when it was made, in Unix milliseconds. The tests open it at this time.

When a change writes something new, add a vault in a new folder, in the same commit. Replace `NEW_NAME`:

```bash
SEALDRIVE_REFERENCE="$PWD/crates/sealdrive-core/tests/vaults/NEW_NAME" cargo test --profile checks -p sealdrive-core --test reference -- --ignored
```

First add to `make_a_reference_vault` what the new version can write. Read `content.txt` before you commit it, and add the vault
to the table above.
