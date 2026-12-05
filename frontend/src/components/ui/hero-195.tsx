import * as React from "react";
import {
  Shield,
  Terminal,
  ArrowRight,
  Code2,
  Lock,
  Radar,
  CheckCircle2,
} from "lucide-react";

import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { BorderBeam } from "@/components/ui/border-beam";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Input } from "@/components/ui/input";

export interface Hero195Props extends React.HTMLAttributes<HTMLDivElement> {
  onStartScan?: () => void;
  onExploreDemo?: () => void;
}

export const Hero195 = React.forwardRef<HTMLDivElement, Hero195Props>(
  ({ className, onStartScan, onExploreDemo, ...props }, ref) => {
    const [quickSnippet, setQuickSnippet] = React.useState(
      'SELECT * FROM accounts WHERE id = \' + req.query.id'
    );

    return (
      <div
        ref={ref}
        className={cn("relative py-4 md:py-6 text-foreground", className)}
        {...props}
      >
        <div className="max-w-4xl mx-auto">
          {/* Main Title & Subtitle - Clean Minimalist Typography */}
          <div className="text-center mb-6">
            <h1 className="text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight mb-2">
              Autonomous Code Security & Evaluation
            </h1>
            <p className="text-sm text-muted-foreground max-w-xl mx-auto">
              Multi-pass AST analysis, AI reasoning, and isolated Docker micro-sandboxes.
            </p>

            <div className="mt-4 flex items-center justify-center gap-2.5">
              <Button
                onClick={onStartScan}
                size="sm"
                className="h-8 px-4 text-xs font-semibold gap-1.5"
              >
                <span>Run Instant Audit</span>
                <ArrowRight className="size-3.5" />
              </Button>

              <Button
                variant="outline"
                size="sm"
                onClick={onExploreDemo}
                className="h-8 px-4 text-xs gap-1.5"
              >
                <Terminal className="size-3.5 text-muted-foreground" />
                <span>5D Scorecard</span>
              </Button>
            </div>
          </div>

          {/* Minimalist Showcase Card */}
          <Card className="relative overflow-hidden rounded-lg border border-border bg-card shadow-sm">
            <BorderBeam
              size={180}
              duration={12}
              delay={0}
              colorFrom="rgba(255, 255, 255, 0.6)"
              colorTo="rgba(255, 255, 255, 0.05)"
              borderWidth={1}
            />

            <CardHeader className="py-2.5 px-4 border-b border-border bg-muted/20 flex flex-row items-center justify-between">
              <div className="flex items-center gap-2">
                <Shield className="size-4 text-foreground" />
                <CardTitle className="text-xs font-semibold">
                  Live Scanner Test
                </CardTitle>
              </div>
              <span className="text-[11px] font-mono text-muted-foreground">
                Tree-sitter AST &middot; Docker Sandbox
              </span>
            </CardHeader>

            <CardContent className="p-4">
              <Tabs defaultValue="scanner" className="w-full">
                <TabsList className="grid grid-cols-3 max-w-xs mx-auto mb-3 bg-muted/50 p-0.5 rounded-md h-8 border border-border">
                  <TabsTrigger value="scanner" className="text-xs rounded-sm">
                    <Code2 className="size-3 mr-1" />
                    Scanner
                  </TabsTrigger>
                  <TabsTrigger value="scorecard" className="text-xs rounded-sm">
                    <Radar className="size-3 mr-1" />
                    5D Radar
                  </TabsTrigger>
                  <TabsTrigger value="verification" className="text-xs rounded-sm">
                    <Lock className="size-3 mr-1" />
                    Sandbox
                  </TabsTrigger>
                </TabsList>

                {/* Tab 1: Scanner Demo */}
                <TabsContent value="scanner" className="space-y-2.5">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="space-y-2">
                      <Input
                        value={quickSnippet}
                        onChange={(e) => setQuickSnippet(e.target.value)}
                        className="bg-background border-border text-xs font-mono h-8"
                        placeholder="Enter code to test..."
                      />

                      <div className="p-2.5 rounded border border-border bg-muted/20 text-xs font-mono space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="text-muted-foreground">Vulnerability:</span>
                          <span className="font-semibold text-foreground">CWE-89 (SQLi)</span>
                        </div>
                        <div className="flex items-center justify-between">
                          <span className="text-muted-foreground">Status:</span>
                          <span className="text-foreground">Deterministic AST Verified</span>
                        </div>
                      </div>
                    </div>

                    <div className="p-2.5 rounded border border-border bg-muted/10 flex flex-col justify-between font-mono text-[11px]">
                      <div className="space-y-1">
                        <div className="p-1 rounded bg-secondary text-muted-foreground truncate">
                          - {quickSnippet}
                        </div>
                        <div className="p-1 rounded bg-secondary text-foreground font-medium truncate">
                          + "SELECT * FROM accounts WHERE id = ?", (id,)
                        </div>
                      </div>

                      <div className="flex items-center justify-between text-muted-foreground pt-1.5 border-t border-border mt-2">
                        <span className="flex items-center gap-1 text-foreground">
                          <CheckCircle2 className="size-3" /> Validated
                        </span>
                        <span>Zero Regression</span>
                      </div>
                    </div>
                  </div>
                </TabsContent>

                {/* Tab 2: 5-Axis Preview */}
                <TabsContent value="scorecard" className="space-y-2.5">
                  <div className="grid grid-cols-5 gap-2">
                    {[
                      { label: "Security", val: "97.0" },
                      { label: "Maintainability", val: "65.8" },
                      { label: "Efficiency", val: "100.0" },
                      { label: "Architecture", val: "100.0" },
                      { label: "Edge-Cases", val: "85.0" },
                    ].map((dim) => (
                      <div
                        key={dim.label}
                        className="p-2 rounded border border-border bg-muted/20 text-center"
                      >
                        <div className="text-[10px] text-muted-foreground truncate">{dim.label}</div>
                        <div className="text-sm font-bold font-mono mt-0.5">{dim.val}</div>
                      </div>
                    ))}
                  </div>
                </TabsContent>

                {/* Tab 3: Sandbox */}
                <TabsContent value="verification">
                  <div className="p-3 rounded border border-border bg-muted/20 font-mono text-[11px] space-y-1">
                    <p className="text-muted-foreground"># Initializing ephemeral unprivileged container...</p>
                    <p className="text-foreground">$ pytest tests/test_exploit.py</p>
                    <p className="text-muted-foreground">test_sqli_exploit ... <span className="text-foreground font-semibold">VULNERABILITY CONFIRMED</span></p>
                    <p className="text-foreground font-medium">test_sqli_exploit ... PASSED (Exploit Neutralized)</p>
                  </div>
                </TabsContent>
              </Tabs>
            </CardContent>
          </Card>
        </div>
      </div>
    );
  }
);
Hero195.displayName = "Hero195";

export default Hero195;
