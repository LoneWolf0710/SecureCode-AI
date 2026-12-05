import { ChartConfig } from "@/components/ui/chart";

export const app1User = {
  name: "Alex Vance",
  initials: "AV",
  avatar: "",
  email: "alex.vance@securecode.ai",
  role: "Lead Security Architect",
};

export const app1Chart = [
  { week: "W1", opened: 28, completed: 22 },
  { week: "W2", opened: 35, completed: 30 },
  { week: "W3", opened: 31, completed: 34 },
  { week: "W4", opened: 42, completed: 38 },
  { week: "W5", opened: 48, completed: 45 },
  { week: "W6", opened: 52, completed: 49 },
  { week: "W7", opened: 40, completed: 44 },
  { week: "W8", opened: 46, completed: 53 },
];

export const app1ChartConfig = {
  opened: {
    label: "Detected Issues",
    color: "#08B1BA",
  },
  completed: {
    label: "Verified Patches",
    color: "#3A57E8",
  },
} satisfies ChartConfig;

export const app1Projects = [
  {
    id: "proj-1",
    name: "Payment Gateway Refactor",
    status: "In progress" as const,
    description: "CWE-89 parameterization and micro-sandbox exploit verification across checkout flow.",
    progress: 74,
    dueDate: "Nov 14",
    team: [
      { name: "Elena Rostova", initials: "ER", avatar: "" },
      { name: "David Chen", initials: "DC", avatar: "" },
    ],
  },
  {
    id: "proj-2",
    name: "Auth Core Token Migration",
    status: "In review" as const,
    description: "JWT hardening, session invalidation on privilege change, and CWE-78 path escaping.",
    progress: 92,
    dueDate: "Nov 06",
    team: [{ name: "Sarah Miller", initials: "SM", avatar: "" }],
  },
  {
    id: "proj-3",
    name: "Polyglot AST Ingestion Service",
    status: "Planning" as const,
    description: "Rust and Go Tree-sitter AST symbol scoping for deterministic multi-language cross-checks.",
    progress: 35,
    dueDate: "Dec 02",
    team: [
      { name: "Marcus Aurel", initials: "MA", avatar: "" },
      { name: "Elena Rostova", initials: "ER", avatar: "" },
    ],
  },
];

export const app1Activity = [
  {
    id: "act-1",
    person: { name: "David Chen", initials: "DC", avatar: "" },
    action: "merged verified AST patch for CWE-89 in auth_service.py",
    time: "12m ago",
  },
  {
    id: "act-2",
    person: { name: "Sarah Miller", initials: "SM", avatar: "" },
    action: "triggered 5-axis scorecard recalculation for Candidate Submission #11bf0375",
    time: "48m ago",
  },
  {
    id: "act-3",
    person: { name: "Elena Rostova", initials: "ER", avatar: "" },
    action: "confirmed Docker micro-sandbox exploit neutralization on Node.js ping service",
    time: "2h ago",
  },
  {
    id: "act-4",
    person: { name: "Marcus Aurel", initials: "MA", avatar: "" },
    action: "submitted new Go repository URL for deterministic security scanning",
    time: "4h ago",
  },
];
