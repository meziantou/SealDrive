// C ABI of sealdrive-ffi (see src/lib.rs). Every function returning `char *` returns a JSON document,
// {"ok": value} or {"error": {"code": "...", "message": "..."}}, to free with sd_string_free. An error can also have
// "outcome_unknown": true: the change is kept on this device, and may still be applied at the next sync.
// Calls block: use them from a background thread.
#ifndef SEALDRIVE_H
#define SEALDRIVE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SdVault SdVault;
typedef struct SdReader SdReader;
typedef struct SdSecret SdSecret;
typedef struct SdTransfer SdTransfer;

void sd_string_free(char *s);
char *sd_version(void);

// How hard a new password is to guess: {"ok": {"ok": bool, "score": 0 to 4, "hint": text or null}}.
char *sd_password_strength(const uint8_t *password, uint64_t password_length);

char *sd_vault_probe(const char *config_json);
void sd_vault_free(SdVault *vault);

// Passwords and keys are never in JSON, which the caller could not erase. See src/lib.rs.
char *sd_vault_create_secret(const char *config_json, const char *options_json, const uint8_t *password, uint64_t password_length, SdSecret **recovery_key, SdVault **out);
char *sd_vault_unlock_secret(const char *config_json, const char *credential_json, const uint8_t *secret, uint64_t secret_length, SdVault **out);
// The methods that take a new password or create a recovery key: "add_password_slot" [label], "add_recovery_slot",
// "change_password" [slot], "rotate_master_key" [methods] and "remove_slot_and_rotate" [slot, methods], where methods are
// [{"kind": "password"}, {"kind": "recovery"}] or one of them. recovery_key receives null when none is created.
char *sd_vault_call_secret(const SdVault *vault, const char *method, const char *args_json, const uint8_t *password, uint64_t password_length, SdSecret **recovery_key);
char *sd_vault_export_key_bundle(const SdVault *vault, SdSecret **out);

// The ID of a vault without its sealdrive.json, for which sd_vault_probe returns a null vault_id.
char *sd_vault_identify(const char *config_json, const char *credential_json, const uint8_t *secret, uint64_t secret_length);

// Bytes that are erased when freed.
const uint8_t *sd_secret_data(const SdSecret *secret);
uint64_t sd_secret_length(const SdSecret *secret);
void sd_secret_free(SdSecret *secret);

char *sd_vault_call(const SdVault *vault, const char *method, const char *args_json);
// To follow the calls below that take one, and cancel them from another thread ("Cancelled"). They also accept null.
SdTransfer *sd_transfer_new(void);
// The number of bytes of the file transferred so far.
uint64_t sd_transfer_done(const SdTransfer *transfer);
void sd_transfer_cancel(const SdTransfer *transfer);
// Once the call that uses it has returned.
void sd_transfer_free(SdTransfer *transfer);

// Both imports return the node ID ("" if skipped). For the exact {node, version} pair, use
// sd_vault_call with "import_file" or "import_version" and the same arguments (null if skipped).
char *sd_vault_import_file(const SdVault *vault, const char *parent, const char *name, const char *source_path, const char *on_conflict, const SdTransfer *transfer);
char *sd_vault_import_version(const SdVault *vault, const char *node, const char *base_version, const char *source_path, const SdTransfer *transfer);
// Many small files are imported much faster together, with sd_vault_call:
//   "import_files" [[[parent, name, source_path], ...], on_conflict]: at most 256 files and 4 MiB, of 1 MiB each, in one
//     transaction. Returns an array with, for each file, its node ID, "" if it was skipped, or null if it was refused:
//     import that one on its own to know why. If the call fails, no file is saved, unless the error has "outcome_unknown".
//   "create_folders" [parent, [[name, ...], ...]]: creates the folders at these paths below parent, with their parents, or
//     finds them. Returns an array of node IDs, null for a path that was refused.
// The same from memory, so that no decrypted copy is written to the disk. Returns {node, version}.
char *sd_vault_write_version(const SdVault *vault, const char *node, const char *base_version, const uint8_t *content, uint64_t length);
// For when that fails and the vault has to be locked: keeps the content on this device, encrypted. Returns the draft's ID,
// for sd_vault_call with "publish_draft" or "delete_draft" ("drafts" lists them). With a folder as node, it is a new file in
// it. draft is "", or the ID of the draft whose content is replaced.
char *sd_vault_keep_draft(const SdVault *vault, const char *node, const char *name, const char *base_version, const char *draft, const uint8_t *content, uint64_t length);
char *sd_vault_export_file(const SdVault *vault, const char *node, const char *version, const char *dest_path, const SdTransfer *transfer);

// Reading by parts: open returns the size, read the number of bytes written to the buffer.
char *sd_vault_open_read(const SdVault *vault, const char *node, const char *version, SdReader **out);
char *sd_reader_read(const SdReader *reader, uint64_t offset, uint8_t *buffer, uint64_t length);
void sd_reader_free(SdReader *reader);

#ifdef __cplusplus
}
#endif

#endif
