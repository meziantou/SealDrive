# SealDrive

## Storage changes must be backward compatible

Since 1 January 2027, **every change to the storage must be backward compatible**. This covers
the objects of a vault, and what a device keeps locally.

- Read [docs/storage-format.md](docs/storage-format.md#compatibility) before you change what is written or read, and update it
  in the same change.
- Never remove the code that reads an old form. Never reuse a number or the name of a setting.
- Never edit, delete or make again a vault in `crates/sealdrive-core/tests/vaults/`, nor a published value in
  `crates/sealdrive-core/tests/vectors.rs` and `vectors/operations.txt`. If a test fails, fix the code.
- When a change writes something new, add a reference vault and test values for it, and make sure that installed versions can't
  damage it (`required_features`, §16.6 of the format).
- If a change can't be backward compatible, stop and ask.

```bash
cargo test --profile checks -p sealdrive-core --test reference --test vectors
```
