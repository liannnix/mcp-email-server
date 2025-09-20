Не работает подключение к аккаунту basealt


Если запущен без аргументов, то должен выводить help.

accounts: В таблице нужно выводить все параметры аккаунта.
folders: Нужно выводить количество писем всего и количество непрочитанных.


emails: Нужно исправить отображение
Нужно выводить размер письма.
Должны отображаться все поля, что будут переданы по MCP.
9. =?utf-8?b?0KLQtdGB0YLQvtCy0L7QtSDQv9C40YHRjNC80L4g0LTQu9GPINC/0YA=?=
 =?utf-8?b?0L7QstC10YDQutC4INGB0YLQsNGC0YPRgdCwINC/0YDQvtGH0YLQtdC90LjRjw==?=
   From: Andrey Limachko <liannnix@giran.cyou>
   Date: 2025-09-21 02:14
   UID: 1495






[liannnix@nettop mcp-email-server]$ uv run mcp-email-server search -a giran "tmux"
⠋ Searching for 'tmux'...2025-09-21 02:10:35.512 | INFO     | mcp_email_server.config:get_settings:322 - Loading settings from /home/SMB.LAN/liannnix/.config/zerolib/mcp_email_server/config.toml
⠋ Searching for 'tmux'...2025-09-21 02:10:36.332 | INFO     | mcp_email_server.emails.classic:get_emails_stream:583 - Get: Search criteria: ['TEXT', '"tmux"']
2025-09-21 02:10:36.407 | WARNING  | mcp_email_server.emails.classic:get_emails_stream:601 - No messages returned from search
⠸ Searching for 'tmux'...2025-09-21 02:10:36.623 | INFO     | mcp_email_server.emails.classic:get_email_count:748 - Count: Search criteria: ['TEXT', '"tmux"']
🔍 Search results for 'tmux' in INBOX (Total: 0)
--------------------------------------------------------------------------------
No results found








[liannnix@nettop mcp-email-server]$ uv run mcp-email-server search -a giran  tmux
⠋ Searching for 'tmux'...2025-09-21 02:11:09.959 | INFO     | mcp_email_server.config:get_settings:322 - Loading settings from /home/SMB.LAN/liannnix/.config/zerolib/mcp_email_server/config.toml
⠋ Searching for 'tmux'...2025-09-21 02:11:10.769 | INFO     | mcp_email_server.emails.classic:get_emails_stream:583 - Get: Search criteria: ['TEXT', '"tmux"']
2025-09-21 02:11:10.839 | WARNING  | mcp_email_server.emails.classic:get_emails_stream:601 - No messages returned from search
⠹ Searching for 'tmux'...2025-09-21 02:11:11.044 | INFO     | mcp_email_server.emails.classic:get_email_count:748 - Count: Search criteria: ['TEXT', '"tmux"']
🔍 Search results for 'tmux' in INBOX (Total: 0)
--------------------------------------------------------------------------------
No results found

