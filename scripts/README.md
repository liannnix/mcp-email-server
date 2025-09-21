# Test Scripts

This directory contains various test scripts used to debug and verify the MCP Email Server functionality.

## Email Retrieval and UID Testing

- **`find_dbus_email.py`** - Find email with specific subject "dbus-cpp-5.0.5-alt1: Sisyphus/x86_64 test rebuild failed" in ALT folder
- **`get_uid_8310.py`** - Attempt to retrieve email with UID 8310 from ALT folder using different approaches
- **`test_specific_uid.py`** - Test fetching specific email with UID 8310 using get_email_by_uid
- **`test_uid_8310.py`** - Test page_email functionality with UID 8310
- **`test_working_uid.py`** - Test with known working UIDs to verify the fix works correctly

## IMAP Diagnostics

- **`diagnose_imap.py`** - Diagnose IMAP response format to understand why content retrieval is failing
- **`debug_extraction.py`** - Debug the email content extraction process
- **`test_connection.py`** - Test basic IMAP connection and folder listing to verify connectivity

## Folder and UID Discovery

- **`list_available_uids.py`** - List available UIDs to see what emails are accessible
- **`list_folders_test.py`** - List all folders to see where emails might be located
- **`test_all_folders.py`** - Test searching for UID 8310 across all folders
- **`test_older_uids.py`** - Test fetching older emails that might include specific UIDs

## Usage

All scripts can be run directly:

```bash
python scripts/find_dbus_email.py
python scripts/get_uid_8310.py
# etc.
```

Make sure you have the required email account configuration set up in your config file before running these scripts.
