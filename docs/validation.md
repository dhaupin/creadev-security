# Validation

| Helper | Contract |
|---|---|
| `validateUUID` | 8-4-4-4-12 hex UUID |
| `validateBranchName` | Git-safe ref; rejects `..`, leading `-`, `.lock`, trailing `.`, control/special chars |
| `validateFilePath` | Relative path; rejects absolute paths, `..`, `//`, control chars, and percent-encoded `%2e`/`%2f`/`%5c`/`%00` |
| `validateSHA` / `validateShortSHA` | 40-hex / 7-40-hex |
| `validateRepoFullName` | `owner/repo`, each segment starts alphanumeric |
| `validateCommitMessage` | 5000 chars or fewer, no NUL/control except tab/newline |

## Hardening in 0.3.4

Branch names may not end in `/`; file paths may not use a Windows drive
letter; owner/repo names may not end in `.` or `.git`.
