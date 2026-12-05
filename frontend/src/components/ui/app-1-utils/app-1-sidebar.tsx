import React from "react";
import {
  LayoutDashboard,
  Code2,
  Radar,
  Terminal,
  ShieldCheck,
  PlusCircle,
} from "lucide-react";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/app-1-utils/sidebar";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { HopeLogoMark } from "@/components/HopeBrand";
import { User } from "@/types";

export type NavSection = "dashboard" | "studio" | "scorecards" | "sandbox" | "vault";

interface App1SidebarProps {
  currentSection?: NavSection;
  onSelectSection?: (section: NavSection) => void;
  onStartAudit?: () => void;
  user?: User | null;
  pendingCount?: number;
}

export function App1Sidebar({
  currentSection = "dashboard",
  onSelectSection = () => {},
  onStartAudit,
  user = null,
  pendingCount = 0,
}: App1SidebarProps) {

  const homeItems = [
    { id: "dashboard" as NavSection, title: "Dashboard", icon: LayoutDashboard },
  ];

  const securityItems = [
    { id: "studio" as NavSection, title: "Code Studio & Fix", icon: Code2 },
    { id: "scorecards" as NavSection, title: "5D Scorecards", icon: Radar },
    { id: "sandbox" as NavSection, title: "Sandbox Lab", icon: Terminal },
    {
      id: "vault" as NavSection,
      title: "Audit Vault",
      icon: ShieldCheck,
      badge: pendingCount > 0 ? String(pendingCount) : undefined,
    },
  ];

  const renderMenuItem = (item: {
    id: NavSection;
    title: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: string;
  }) => {
    const isActive = currentSection === item.id;
    return (
      <SidebarMenuItem key={item.id}>
        <SidebarMenuButton
          tooltip={item.title}
          isActive={isActive}
          onClick={() => onSelectSection(item.id)}
          className={`h-10 px-3.5 rounded-lg gap-3 cursor-pointer text-[14px] font-medium transition-all ${
            isActive
              ? "!bg-[#3A57E8] !text-white shadow-hope-primary hover:!bg-[#344ED1] hover:!text-white"
              : "text-sidebar-foreground hover:bg-secondary hover:text-primary dark:hover:text-white"
          }`}
        >
          <item.icon className={`size-4 shrink-0 ${isActive ? "text-white" : ""}`} />
          <span>{item.title}</span>
          {item.badge && (
            <span
              className={`ml-auto rounded-full px-2 py-0.5 text-[11px] font-mono font-semibold ${
                isActive
                  ? "bg-white/20 text-white"
                  : "bg-secondary text-primary"
              }`}
            >
              {item.badge}
            </span>
          )}
        </SidebarMenuButton>
      </SidebarMenuItem>
    );
  };

  return (
    <Sidebar
      variant="sidebar"
      collapsible="icon"
      className="border-r border-sidebar-border hope-sidebar-shadow"
    >
      {/* Hope UI Brand Header */}
      <SidebarHeader className="h-[72px] px-4 flex flex-row items-center border-b border-sidebar-border">
        <div className="flex items-center gap-3 overflow-hidden">
          <div className="size-9 rounded-lg bg-secondary flex items-center justify-center shrink-0">
            <HopeLogoMark className="size-6" />
          </div>
          <div className="flex flex-col truncate group-data-[collapsible=icon]:hidden">
            <span className="text-[17px] font-bold tracking-tight text-foreground leading-none font-display">
              SecureCode <span className="text-primary">AI</span>
            </span>
            <span className="text-[11px] text-muted-foreground mt-1">
              Hope UI Security Suite
            </span>
          </div>
        </div>
      </SidebarHeader>

      <SidebarContent className="px-2 py-3">
        {/* HOME Section */}
        <SidebarGroup>
          <SidebarGroupLabel className="px-3 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground/80">
            Home
          </SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>{homeItems.map(renderMenuItem)}</SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>

        <div className="mx-3 my-1 border-t border-sidebar-border" />

        {/* PAGES / SECURITY SUITE */}
        <SidebarGroup>
          <SidebarGroupLabel className="px-3 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground/80">
            Security Pipeline
          </SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {securityItems.map(renderMenuItem)}
              {onStartAudit && (
                <SidebarMenuItem>
                  <SidebarMenuButton
                    tooltip="New Security Audit"
                    onClick={onStartAudit}
                    className="h-10 px-3.5 rounded-lg gap-3 cursor-pointer text-[14px] font-medium text-primary hover:bg-secondary mt-1"
                  >
                    <PlusCircle className="size-4 shrink-0" />
                    <span>New Audit</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              )}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>

      {/* Hope UI Sidebar Footer */}
      <SidebarFooter className="p-3 border-t border-sidebar-border mt-auto">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 truncate">
            <Avatar className="size-9 shrink-0 ring-2 ring-primary/20">
              <AvatarFallback className="text-xs bg-primary text-white font-semibold">
                {user?.full_name?.slice(0, 2).toUpperCase() || "SC"}
              </AvatarFallback>
            </Avatar>
            <div className="flex flex-col truncate group-data-[collapsible=icon]:hidden">
              <span className="text-xs font-semibold text-foreground truncate">
                {user?.full_name || "Security Workspace"}
              </span>
              <span className="text-[11px] text-muted-foreground truncate">
                Local Console
              </span>
            </div>
          </div>
        </div>
      </SidebarFooter>
    </Sidebar>
  );
}

export default App1Sidebar;
