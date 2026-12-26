// Enumerations mirrored from the backend (validated there; used here for forms).

export const CASE_CATEGORIES = ["cybercrime", "osint", "fraud", "phishing", "mobile_forensics", "incident_response", "web_security", "academic", "custom"];
export const CASE_STATUSES = ["open", "active", "on_hold", "closed", "archived"];
export const CASE_PRIORITIES = ["low", "medium", "high", "critical"];
export const CONFIDENTIALITY = ["public", "internal", "confidential", "restricted"];
export const CUSTODY_MANUAL_ACTIONS = ["acquisition", "analysis", "transfer", "report_generation", "administrative", "correction"];
export const FINDING_TYPES = ["domain", "url", "ip", "organization", "username", "email_address", "note", "document", "dns_record", "whois_record", "screenshot", "dataset", "other"];
export const CLASSIFICATIONS = ["verified_fact", "observation", "unverified", "hypothesis", "conflicting"];
export const CONFIDENCE = ["low", "medium", "high"];
export const SOURCE_TYPES = ["website", "document", "dataset", "public_record", "dns_export", "whois_export", "screenshot", "publication", "other"];
export const RELIABILITY = ["reliable", "usually_reliable", "fairly_reliable", "unreliable", "unknown"];
export const NODE_TYPES = ["case", "evidence", "domain", "ip", "url", "organization", "source", "email", "hash", "event", "note"];
export const RELATIONS = ["references", "observed_in", "derived_from", "associated_with", "imported_from", "analyst_hypothesis"];
export const IOC_TYPES = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "sha512"];
export const NOTE_TYPES = ["note", "checklist", "conclusion", "bookmark", "reference"];
export const TIMELINE_CATEGORIES = ["manual", "evidence", "log", "metadata", "email", "android", "network", "investigator", "osint"];
export const TS_QUALITIES = ["exact", "approximate", "uncertain", "conflicting"];
export const HASH_ALGORITHMS = ["sha256", "sha512", "sha1", "md5"];
export const SEARCH_TYPES = ["case", "evidence", "finding", "note", "timeline", "indicator", "log_import", "capture", "email", "document", "android", "metadata", "source"];
export const USERNAME_CAVEAT = "A matching username across platforms is not proof that the accounts belong to the same person.";
