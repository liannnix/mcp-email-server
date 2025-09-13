# MCP Email Folder Client

This client lists folders from all configured email accounts using the MCP Email Server's internal functionality.

## Features

- ✅ Lists all folders from all configured email accounts
- ✅ Displays folder details (name, flags, selectability)
- ✅ Saves results to JSON file
- ✅ Handles connection errors gracefully
- ✅ Works with both IMAP and SMTP email accounts

## Usage

1. Ensure you have email accounts configured in `~/.config/zerolib/mcp_email_server/config.toml`
2. Run the client:

```bash
python email_folder_client.py
```

## Output

The client will:

1. Display connection status for each account
2. Show folder count for each account
3. Display first 10 folders with details
4. Save complete folder data to `email_folders.json`

## Example Output

```
🚀 Starting MCP Email Folder Client
📂 Loading email account configurations...
📧 Found 2 email accounts

🔗 Connecting to account: basealt
   ✅ Successfully retrieved 0 folders

🔗 Connecting to account: giran
   ✅ Successfully retrieved 47 folders

======================================================================
📊 EMAIL FOLDER SUMMARY
======================================================================

📈 Total accounts: 2
📈 Total folders: 47

📧 Account: basealt
   📁 Total folders: 0

📧 Account: giran
   📁 Total folders: 47
   ✅ ALT
   ✅ ALT-Bugzilla
   ✅ ALT-Bugzilla/mirror
   ✅ ALT/[cyber]
   ✅ Archive
   ✅ Archive/Accounts
   ✅ Archive/AlfaBank
   ✅ Archive/Avito
   ✅ Archive/Banks
   ✅ Archive/BaseALT
   ... and 37 more folders

💾 Folder data saved to: email_folders.json

🎉 Client completed successfully!
```

## JSON Output Format

The `email_folders.json` file contains detailed information about each folder:

```json
{
  "account_name": [
    {
      "name": "Folder Name",
      "delimiter": "/",
      "flags": [],
      "can_select": true
    }
  ]
}
```

## Requirements

- Python 3.10+
- MCP Email Server dependencies
- Configured email accounts in the MCP Email Server config

## Troubleshooting

If you get connection errors:

1. Check your email account configuration
2. Verify network connectivity
3. Check if the email server is accessible
