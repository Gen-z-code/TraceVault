-- Built-in local detection rules (editable copies can be created; built-ins can be disabled).
-- Every match is an OBSERVATION requiring investigation, not a confirmed attack.

INSERT INTO detection_rules (id, name, description, rule_kind, field, pattern, event_type, group_by, threshold, window_secs, severity, enabled, builtin, created_at) VALUES
('RULE-BUILTIN-001', 'Repeated authentication failures', 'Five or more failed logins from the same source within 5 minutes.', 'threshold', 'event_type', '', 'auth_failure', 'src_ip', 5, 300, 'medium', 1, 1, '2026-01-01T00:00:00.000Z'),
('RULE-BUILTIN-002', 'Repeated failures for one account', 'Five or more failed logins targeting the same user name within 10 minutes.', 'threshold', 'event_type', '', 'auth_failure', 'user_name', 5, 600, 'medium', 1, 1, '2026-01-01T00:00:00.000Z'),
('RULE-BUILTIN-003', 'Burst of HTTP client errors', 'Twenty or more 4xx responses for one client within 60 seconds (possible scanning or enumeration).', 'threshold', 'event_type', '', 'http_4xx', 'src_ip', 20, 60, 'low', 1, 1, '2026-01-01T00:00:00.000Z'),
('RULE-BUILTIN-004', 'SQL injection-like request', 'Request path contains common SQL injection syntax.', 'regex', 'http_path', '(?i)(union(\s|%20|\+)+(all(\s|%20|\+)+)?select|information_schema|sleep\(\d+\)|benchmark\(|%27(\s|%20|\+)*or(\s|%20|\+)*%27|''(\s|%20|\+)*or(\s|%20|\+)*''?1''?=''?1)', '', '', 0, 0, 'medium', 1, 1, '2026-01-01T00:00:00.000Z'),
('RULE-BUILTIN-005', 'Path traversal-like request', 'Request path contains directory traversal sequences.', 'regex', 'http_path', '(?i)(\.\./|\.\.\\|%2e%2e(%2f|/|%5c)|\.\.%2f|%252e%252e)', '', '', 0, 0, 'medium', 1, 1, '2026-01-01T00:00:00.000Z'),
('RULE-BUILTIN-006', 'Known scanner user agent', 'Log line references a common automated scanning tool.', 'regex', 'raw_line', '(?i)\b(nikto|sqlmap|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei)\b', '', '', 0, 0, 'low', 1, 1, '2026-01-01T00:00:00.000Z'),
('RULE-BUILTIN-007', 'Successful root login', 'Direct interactive login as root was accepted.', 'regex', 'raw_line', 'Accepted (password|publickey|keyboard-interactive/pam) for root ', '', '', 0, 0, 'medium', 1, 1, '2026-01-01T00:00:00.000Z'),
('RULE-BUILTIN-008', 'Privileged command execution', 'sudo command execution recorded.', 'regex', 'raw_line', 'sudo(\[\d+\])?:.*COMMAND=', '', '', 0, 0, 'info', 1, 1, '2026-01-01T00:00:00.000Z'),
('RULE-BUILTIN-009', 'Login attempt for invalid user', 'Authentication attempted for a non-existent account.', 'regex', 'raw_line', '(?i)invalid user ', '', '', 0, 0, 'low', 1, 1, '2026-01-01T00:00:00.000Z'),
('RULE-BUILTIN-010', 'Burst of firewall blocks', 'Twenty or more blocked connections from one source within 60 seconds.', 'threshold', 'event_type', '', 'firewall_block', 'src_ip', 20, 60, 'low', 1, 1, '2026-01-01T00:00:00.000Z'),
('RULE-BUILTIN-011', 'Burst of HTTP server errors', 'Ten or more 5xx responses within 60 seconds.', 'threshold', 'event_type', '', 'http_5xx', 'host', 10, 60, 'low', 1, 1, '2026-01-01T00:00:00.000Z');

INSERT INTO report_templates (id, name, sections_json, branding_json, created_at) VALUES
('TPL-STANDARD', 'Standard investigation report',
 '["cover","case_information","investigator","executive_summary","objectives","scope_authorization","methodology","evidence_inventory","osint_findings","technical_analysis","timeline","relationships","ioc_summary","chain_of_custody","findings_confidence","limitations","recommendations","conclusion","appendices"]',
 '{}', '2026-01-01T00:00:00.000Z'),
('TPL-PHISHING', 'Phishing analysis report',
 '["cover","case_information","investigator","executive_summary","scope_authorization","methodology","evidence_inventory","technical_analysis","ioc_summary","timeline","chain_of_custody","findings_confidence","limitations","recommendations","conclusion","appendices"]',
 '{}', '2026-01-01T00:00:00.000Z');
