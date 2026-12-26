# TraceVault user guide

This guide covers version 0.1.0. TraceVault runs entirely on your computer and never contacts the internet. What each module *cannot* do is listed in [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).

## 1. Workspaces

A workspace is a folder that holds everything for your investigations: the database (`tracevault.db`), the evidence vault (`evidence/`), generated reports (`reports/`), exports (`exports/`), backups (`backups/`), temporary files (`tmp/`) and application logs (`logs/`).

- **New workspace:** on the welcome screen choose **New workspace**, click **Browse**, pick an empty folder, and click **Create**.
- **Open a workspace:** use **Open folder…** or click a recent workspace.
- **Close or switch:** click the folder icon at the bottom of the sidebar. Running background jobs are cancelled.

On first open you complete an **investigator profile** (name and investigator ID). It is recorded in audit and custody entries and in reports.

Keep workspaces on an encrypted disk (BitLocker or LUKS). The optional application lock protects the session but does not encrypt files.

## 2. Cases

**Cases → New case** creates a case with an ID of the form `TV-YYYY-XXXXXX`. Record the authorization and scope fields: they show up in reports and document why the work is lawful.

Choose the active case with the case switcher at the top of the window. Most modules work on the active case.

**Archive** makes a case read-only; **Reopen** reverses it. Both are written to the audit log.

## 3. Evidence Vault

1. Click **Import evidence**, then **Choose files…**. Optionally add source, acquisition date and notes, then import.
2. Each file is copied into the vault in a single pass and hashed with SHA-256 and SHA-512, plus SHA-1/MD5 if they are enabled in Settings. The vault copy is made read-only, and **the original file is never modified**.
3. A file already in the case (same SHA-256) is refused as a duplicate.

On an evidence item:

- **Preview** shows text or images safely. Nothing is executed, and documents are never opened in another application.
- **Integrity → Verify** re-hashes the vault copy and compares it with the hash recorded at import. **Verify all** checks every item in the case.
- **Export copy** writes a copy to a destination you choose and records a custody event with your reason.

## 4. Chain of Custody and audit log

Every evidence import, verification and export creates a custody event, and every change in the workspace creates an audit entry. Both are **hash-chained**: each entry includes the hash of the previous one.

- **Verify chain** recomputes the chain and reports the first broken link, if any.
- **Record event** adds a manual event, such as a transfer, seal or storage-location change, with recipient and location.
- Entries are never edited. To fix a mistake, use **Correct**, which adds a correction event that references the original.

## 5. Hash

- **File:** choose a file and the algorithms to compute. The file is only read, not imported.
- **Text:** hash a string, for example a known value.
- **Compare:** compare two hashes, ignoring letter case and leading/trailing whitespace.
- **Manifest:** check a manifest (`sha256sum`/`md5sum` format, or CSV with `path,hash`) against a case's evidence, or export the case's hashes as a manifest.

## 6. Metadata

Pick an evidence item and click **Extract metadata**. The module shows camera/EXIF fields (including GPS if present), document properties for PDF and Office files, and media properties. Each timestamp carries a quality flag (`exact`, `approximate`, `uncertain`, `missing`).

Fields the file does not contain show **Unavailable**. Embedded metadata is a claim made by the file and can be wrong or forged.

## 7. OSINT

Use this module to record research you did elsewhere. TraceVault performs **no lookups**.

- **Add finding:** record the subject, platform, value, source URL (stored as text and never opened), collection time, confidence and caveats.
- **Import CSV/JSON:** bring in findings from your own notes or tools.
- **Add source:** keep a register of sources.
- **Compare:** list findings for the same subject that conflict.

A matching username on two platforms is **not** proof that the accounts belong to the same person. TraceVault shows this caveat on username findings.

## 8. Security Logs

1. Click **Import log** and pick a file: auth/syslog, Apache/Nginx, firewall, JSON/JSONL, CSV, or Windows events exported as XML.
2. Choose a format, or leave **auto**. For syslog lines without a year, give the year. Give a fixed UTC offset if the log is not in UTC.
3. Events are parsed and detection rules run. Parsed events can be browsed, filtered and opened.

**Rules → New rule** creates either:

- a **regex** rule over a field, or
- a **threshold** rule, for example 5 failed logins from one `src_ip` within 10 minutes.

Rule hits appear under **Findings** with the matching lines.

## 9. Network captures

Pick a PCAP/PCAPNG evidence item and click **Analyze capture**. The results show:

- packet and byte totals, the time range, and link types;
- protocol breakdown, traffic per minute, and top talkers and ports;
- conversations and DNS queries/answers.

Malformed or truncated packets are counted, not hidden.

## 10. IOC

- **Add indicator:** type a value; the type (IP, domain, URL, email, hash…) is detected and defanged forms such as `hxxp://bad[.]test` are refanged.
- **Import:** paste values, import a CSV with a `value` column, or import a STIX 2.1 bundle (validated first).
- **Match against case data:** searches parsed logs, captures, emails and documents in this case for the indicators.
- Export as **STIX 2.1** or **CSV**.

## 11. Email

Pick an `.eml` evidence item and click **Analyze message**, or use **Paste headers**. The tabs show:

- **Summary:** sender, recipients, Reply-To, and authentication results **as recorded in the headers**. TraceVault does not verify SPF/DKIM/DMARC itself.
- **Hops:** the `Received:` chain, origin first.
- **Headers** and **MIME:** the raw headers and the part structure. Attachments are hashed, and declared type is compared with detected type.
- **URLs:** listed as inert text that you can copy. Links are never opened, and remote images are never loaded.

## 12. Documents

Click **Analyze document** for PDF, Office, CSV, JSON or text. The result shows properties, active content (JavaScript, macros, embedded files, external references), links and observables, and extracted text with keyword **Search**.

**Compare** two documents to see property and content differences. There is no OCR.

## 13. Android

Analyze artifacts you have already extracted lawfully: `getprop` output, package lists, `dumpsys package`, logcat, bugreport text, or a SQLite database. Click **Analyze artifact**.

SQLite databases open in a read-only table browser. TraceVault never connects to a device.

## 14. Timeline

The timeline merges events from evidence, metadata, logs, captures, emails, OSINT and Android with your own entries (**Add event**). You can filter by category and date, switch between UTC and local display, and export to CSV.

## 15. Graph

Add entities (**Node**, or **Add case entities** to import them from case data) and relationships (**Relationship**). A relationship must be either:

- **evidence-backed:** it cites an evidence item; or
- a **hypothesis:** you write down your reasoning, and it is shown as a hypothesis everywhere, including reports.

Drag nodes to arrange them, then save the layout. **PNG** exports an image.

## 16. Notes

Notes are Markdown. They autosave as you type, and **Save version** keeps a named version you can restore from **History**.

Typing a record ID links to it: case IDs (`TV-…`) and `EV-`, `FND-`, `TL-`, `IOC-`, `SRC-`, `NOTE-`, `RPT-` and `CE-` IDs. Backlinks list the notes that mention a record. The preview never renders raw HTML, never loads images, and never opens links.

## 17. Reports

1. On **Compose**, choose a template and sections, write the narrative (summary, objectives, methodology, limitations, recommendations, conclusion), and set redaction options.
2. Click **Preview** to see the HTML rendering, then **Generate report** as PDF, HTML, Markdown, JSON or CSV.
3. Each report is stored with its SHA-256. The **Generated reports** tab can verify that hash and **Export** a copy.

Redaction replaces the selected values (emails, IPs, phone numbers, file paths, your own terms) in the report text itself; it does not just hide them. Always review a redacted report before sharing it.

## 18. Search

Full-text search over case data. Filter by type, scope it to the active case or all cases, and optionally include archived cases.

## 19. Backup & Restore

- **Back up workspace** or **Export one case**. Encryption is recommended. The passphrase must be at least 10 characters and **cannot be recovered**.
- **Verify / restore a backup:** checks integrity, can **Preview contents**, and can **Restore into a new folder…**, which must be empty. The restored copy becomes a separate workspace you can open. Restoring never overwrites the current workspace.

## 20. Settings and Diagnostics

**Settings** covers:

- profile, theme and report branding;
- hashing options and the import size limit;
- job and backup defaults;
- privacy options, for example whether original file paths are stored;
- the optional lock password, with an auto-lock timeout.

**Diagnostics** runs health checks: SQLite integrity and foreign keys, both hash chains, presence of vault files, evidence integrity status, background jobs, and the temporary staging area. It also shows the environment, record counts, storage use, the parsers in use and recent errors, plus a jobs table with **Cancel**. Diagnostics can be exported for troubleshooting; the export contains no evidence content.
