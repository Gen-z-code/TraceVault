import {
  Activity, Archive, BookOpen, Briefcase, FileSearch, FileText, Fingerprint, FolderLock, GitFork, Globe2, LayoutDashboard,
  Link2, Mail, Network, ScrollText, Search, Settings, ShieldAlert, Smartphone, Stethoscope, Clock,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

export type NavItem = { path: string; label: string; icon: LucideIcon; caseScoped?: boolean; description: string };
export type NavGroup = { label: string; items: NavItem[] };

export const NAV: NavGroup[] = [
  {
    label: "Overview",
    items: [
      { path: "/dashboard", label: "Dashboard", icon: LayoutDashboard, description: "Workspace overview and recent activity" },
      { path: "/cases", label: "Cases", icon: Briefcase, description: "Create and manage investigations" },
      { path: "/search", label: "Global Search", icon: Search, description: "Full-text search across all records" },
    ],
  },
  {
    label: "Evidence",
    items: [
      { path: "/evidence", label: "Evidence Vault", icon: FolderLock, caseScoped: true, description: "Import, hash, preview and verify evidence" },
      { path: "/custody", label: "Chain of Custody", icon: Link2, caseScoped: true, description: "Hash-chained custody record" },
      { path: "/hash", label: "Hash Analyzer", icon: Fingerprint, description: "Compute, compare and verify hashes" },
      { path: "/metadata", label: "Metadata Analyzer", icon: FileSearch, caseScoped: true, description: "EXIF, document and media metadata" },
    ],
  },
  {
    label: "Analysis",
    items: [
      { path: "/osint", label: "OSINT Workspace", icon: Globe2, caseScoped: true, description: "Record sources and findings" },
      { path: "/timeline", label: "Timeline", icon: Clock, caseScoped: true, description: "Unified, UTC-normalised event timeline" },
      { path: "/graph", label: "Relationship Graph", icon: GitFork, caseScoped: true, description: "Entities and evidence-backed links" },
      { path: "/ioc", label: "IOC Manager", icon: ShieldAlert, caseScoped: true, description: "Indicators, matching and STIX 2.1" },
      { path: "/logs", label: "Security Logs", icon: ScrollText, caseScoped: true, description: "Parse logs and apply detection rules" },
      { path: "/network", label: "Network Capture", icon: Network, caseScoped: true, description: "Offline PCAP/PCAPNG analysis" },
      { path: "/email", label: "Email & Headers", icon: Mail, caseScoped: true, description: "Header, hop and MIME analysis" },
      { path: "/documents", label: "Document Analyzer", icon: FileText, caseScoped: true, description: "Text, links and active content" },
      { path: "/android", label: "Android Workspace", icon: Smartphone, caseScoped: true, description: "Parse previously acquired exports" },
    ],
  },
  {
    label: "Output",
    items: [
      { path: "/notes", label: "Notes & Research", icon: BookOpen, caseScoped: true, description: "Markdown notes with version history" },
      { path: "/reports", label: "Reports", icon: Activity, caseScoped: true, description: "Generate PDF, HTML, Markdown, JSON, CSV" },
    ],
  },
  {
    label: "System",
    items: [
      { path: "/backup", label: "Backup & Restore", icon: Archive, description: "Encrypted backups and verification" },
      { path: "/settings", label: "Settings", icon: Settings, description: "Profile, security and preferences" },
      { path: "/diagnostics", label: "Diagnostics", icon: Stethoscope, description: "Integrity checks and environment" },
    ],
  },
];

export const ALL_NAV = NAV.flatMap((g) => g.items);
