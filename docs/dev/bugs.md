Если cli запущен без аргументов, то должен выводить help.

Для каждой функции нужно выводить все параметры, что возвращют функции MCP сервера.

Странные ошибки. Исправить.

```
[liannnix@nettop mcp-email-server]$ uv run mcp-email-server emails
2025-09-21 04:42:42.507 | INFO     | mcp_email_server.config:get_settings:322 - Loading settings from /home/SMB.LAN/liannnix/.config/zerolib/mcp_email_server/config.toml
Multiple accounts found:
┌───┬─────────┬─────────────────────┐
│ 1 │ basealt │ liannnix@basealt.ru │
│ 2 │ giran   │ liannnix@giran.cyou │
└───┴─────────┴─────────────────────┘

Select account (number): 2
⠴ Fetching emails from INBOX...2025-09-21 04:42:45.190 | INFO     | mcp_email_server.emails.classic:get_emails_stream:652 - Get: Search criteria: ['ALL']
⠦ Fetching emails from INBOX...2025-09-21 04:42:45.267 | INFO     | mcp_email_server.emails.classic:get_emails_stream:693 - Found 1495 message IDs
⠋ Fetching emails from INBOX...2025-09-21 04:42:45.581 | ERROR    | mcp_email_server.emails.classic:_fetch_and_parse:276 - No email content found for UID 1503
2025-09-21 04:42:45.581 | ERROR    | mcp_email_server.emails.classic:get_emails_stream:726 - Failed to retrieve email with UID 1503
⠸ Fetching emails from INBOX...2025-09-21 04:42:45.886 | ERROR    | mcp_email_server.emails.classic:_fetch_and_parse:276 - No email content found for UID 1502
2025-09-21 04:42:45.886 | ERROR    | mcp_email_server.emails.classic:get_emails_stream:726 - Failed to retrieve email with UID 1502
⠧ Fetching emails from INBOX...2025-09-21 04:42:46.189 | ERROR    | mcp_email_server.emails.classic:_fetch_and_parse:276 - No email content found for UID 1501
2025-09-21 04:42:46.190 | ERROR    | mcp_email_server.emails.classic:get_emails_stream:726 - Failed to retrieve email with UID 1501
⠙ Fetching emails from INBOX...2025-09-21 04:42:46.494 | ERROR    | mcp_email_server.emails.classic:_fetch_and_parse:276 - No email content found for UID 1500
2025-09-21 04:42:46.494 | ERROR    | mcp_email_server.emails.classic:get_emails_stream:726 - Failed to retrieve email with UID 1500
⠴ Fetching emails from INBOX...2025-09-21 04:42:46.799 | ERROR    | mcp_email_server.emails.classic:_fetch_and_parse:276 - No email content found for UID 1499
2025-09-21 04:42:46.799 | ERROR    | mcp_email_server.emails.classic:get_emails_stream:726 - Failed to retrieve email with UID 1499
⠇ Fetching emails from INBOX...2025-09-21 04:42:47.106 | ERROR    | mcp_email_server.emails.classic:_fetch_and_parse:276 - No email content found for UID 1498
2025-09-21 04:42:47.106 | ERROR    | mcp_email_server.emails.classic:get_emails_stream:726 - Failed to retrieve email with UID 1498
⠹ Fetching emails from INBOX...2025-09-21 04:42:47.414 | ERROR    | mcp_email_server.emails.classic:_fetch_and_parse:276 - No email content found for UID 1497
2025-09-21 04:42:47.414 | ERROR    | mcp_email_server.emails.classic:get_emails_stream:726 - Failed to retrieve email with UID 1497
⠦ Fetching emails from INBOX...2025-09-21 04:42:47.720 | ERROR    | mcp_email_server.emails.classic:_fetch_and_parse:276 - No email content found for UID 1496
2025-09-21 04:42:47.720 | ERROR    | mcp_email_server.emails.classic:get_emails_stream:726 - Failed to retrieve email with UID 1496
⠴ Fetching emails from INBOX...2025-09-21 04:42:48.402 | INFO     | mcp_email_server.emails.classic:get_email_count:817 - Count: Search criteria: ['ALL']
📧 Emails in INBOX (Page 1, Total: 1495)
--------------------------------------------------------------------------------
1. Test email for read status verification
   From: Andrey Limachko <liannnix@giran.cyou>
   Date: 2025-09-21 04:42
   Size: 0.1 KB
   UID: 1495
   Flags: 📨 Unread

2. Test email for read status verification
   From: Andrey Limachko <liannnix@giran.cyou>
   Date: 2025-09-21 04:42
   Size: 0.1 KB
   UID: 1494
   Flags: 📨 Unread
```

Неверное отображение.

```
9. =?utf-8?b?0KLQtdGB0YLQvtCy0L7QtSDQv9C40YHRjNC80L4g0LTQu9GPINC/0YA=?=
 =?utf-8?b?0L7QstC10YDQutC4INGB0YLQsNGC0YPRgdCwINC/0YDQvtGH0YLQtdC90LjRjw==?=
   From: Andrey Limachko <liannnix@giran.cyou>
   Date: 2025-09-21 02:14
   UID: 1495
```

Кавычки игнорируются. Исправить надо.

```
[liannnix@nettop mcp-email-server]$ uv run mcp-email-server search -a giran "tmux"
⠋ Searching for 'tmux'...2025-09-21 02:10:35.512 | INFO     | mcp_email_server.config:get_settings:322 - Loading settings from /home/SMB.LAN/liannnix/.config/zerolib/mcp_email_server/config.toml
⠋ Searching for 'tmux'...2025-09-21 02:10:36.332 | INFO     | mcp_email_server.emails.classic:get_emails_stream:583 - Get: Search criteria: ['TEXT', '"tmux"']
2025-09-21 02:10:36.407 | WARNING  | mcp_email_server.emails.classic:get_emails_stream:601 - No messages returned from search
⠸ Searching for 'tmux'...2025-09-21 02:10:36.623 | INFO     | mcp_email_server.emails.classic:get_email_count:748 - Count: Search criteria: ['TEXT', '"tmux"']
🔍 Search results for 'tmux' in INBOX (Total: 0)
--------------------------------------------------------------------------------
No results found
```
