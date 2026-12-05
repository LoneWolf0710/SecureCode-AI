import React from "react";
import {
  Radar,
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  ResponsiveContainer,
  Tooltip,
} from "recharts";
import { Shield, RefreshCw, Cpu, Layers, LifeBuoy, Award } from "lucide-react";
import { Scorecard } from "../types";

interface ScorecardRadarProps {
  scorecard: Scorecard;
}

export const ScorecardRadar: React.FC<ScorecardRadarProps> = ({ scorecard }) => {
  const data = (
    scorecard.radar_coordinates && scorecard.radar_coordinates.length === 5
      ? scorecard.radar_coordinates
      : [
          { axis: "Security", score: scorecard.security_score ?? 85, benchmark: 85 },
          { axis: "Maintainability", score: scorecard.maintainability_score ?? 80, benchmark: 80 },
          { axis: "Efficiency", score: scorecard.efficiency_score ?? 75, benchmark: 75 },
          { axis: "Architecture", score: scorecard.architecture_score ?? 80, benchmark: 80 },
          { axis: "Edge-Cases", score: scorecard.edge_case_score ?? 70, benchmark: 70 },
        ]
  ).map((item: any) => ({
    axis: item.axis || item.dimension || "Metric",
    score: typeof item.score === "number" ? item.score : 0,
    benchmark: typeof item.benchmark === "number" ? item.benchmark : 80,
  }));

  const getGrade = (score: number) => {
    if (score >= 90) return { label: "A+", percentile: "Top 5% of audited repos" };
    if (score >= 80) return { label: "A", percentile: "Top 15% of audited repos" };
    if (score >= 70) return { label: "B", percentile: "Production Standard Bar" };
    if (score >= 60) return { label: "C", percentile: "Requires Refactoring" };
    return { label: "D/F", percentile: "Critical Defects Present" };
  };

  const grade = getGrade(scorecard.composite_score);

  const dimensions = [
    {
      name: "Security Posture",
      score: scorecard.security_score,
      weight: "35%",
      color: "#3A57E8",
      icon: Shield,
      desc: "Deterministic penalty deductions based on CWE severity and sandbox proof.",
    },
    {
      name: "Maintainability Index",
      score: scorecard.maintainability_score,
      weight: "20%",
      color: "#08B1BA",
      icon: RefreshCw,
      desc: "AST cyclomatic complexity and Halstead maintainability index.",
    },
    {
      name: "Execution Efficiency",
      score: scorecard.efficiency_score,
      weight: "15%",
      color: "#1AA053",
      icon: Cpu,
      desc: "Algorithmic complexity penalty for nested loops O(n²) and unbounded recursion.",
    },
    {
      name: "Architecture Modularity",
      score: scorecard.architecture_score,
      weight: "15%",
      color: "#3B8AFF",
      icon: Layers,
      desc: "Module coupling, layer separation, and god-file size boundaries (<300 LOC).",
    },
    {
      name: "Edge-Case Handling",
      score: scorecard.edge_case_score,
      weight: "15%",
      color: "#F16A1B",
      icon: LifeBuoy,
      desc: "Guarded input ratio across public parameters, null-checks, and error handlers.",
    },
  ];

  return (
    <div className="space-y-5">
      {/* Top Banner: Composite Score & Radar Chart */}
      <div className="hope-card grid grid-cols-1 lg:grid-cols-12 gap-5 p-6">
        {/* Left: Composite Score Badge */}
        <div className="lg:col-span-4 flex flex-col justify-between p-5 bg-secondary/40 dark:bg-secondary/60 rounded-lg border border-border">
          <div>
            <div className="text-[11px] font-semibold uppercase tracking-wider text-primary mb-1 flex items-center gap-1.5">
              <Award className="size-4" />
              <span>Multi-Dimension Evaluation</span>
            </div>
            <h2 className="text-xl font-bold font-display text-foreground">
              Composite Quality Score
            </h2>
            <p className="text-xs text-muted-foreground mt-1 leading-relaxed">
              Synthesized from AST metrics, static cross-checks, and Docker micro-sandbox proofs.
            </p>
          </div>

          <div className="my-5 text-center">
            <div className="inline-flex flex-col items-center justify-center w-28 h-28 rounded-full border-4 border-[#3A57E8] bg-card shadow-hope-primary">
              <div className="text-3xl font-bold font-display text-foreground">
                {scorecard.composite_score.toFixed(1)}
              </div>
              <div className="text-xs font-semibold text-primary">Grade {grade.label}</div>
            </div>
            <div className="mt-2.5 text-xs font-medium text-muted-foreground">
              {grade.percentile}
            </div>
          </div>

          <div className="pt-3 border-t border-border text-[11px] text-muted-foreground flex items-center justify-between">
            <span>Algorithm: Weighted Mean</span>
            <span className="text-[#1AA053] dark:text-emerald-400 font-semibold">
              100% Deterministic
            </span>
          </div>
        </div>

        {/* Right: 5-Axis Radar Chart */}
        <div className="lg:col-span-8 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div>
              <h3 className="font-bold font-display text-base text-foreground">
                5-Axis Code Quality Radar
              </h3>
              <p className="text-xs text-muted-foreground">
                Benchmark comparison against production standard
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs font-medium">
              <span className="flex items-center gap-1.5 text-foreground">
                <span className="size-2.5 rounded-full bg-[#3A57E8]" />
                Candidate Score
              </span>
              <span className="flex items-center gap-1.5 text-muted-foreground">
                <span className="size-2.5 rounded-full bg-[#08B1BA]" />
                Standard (80)
              </span>
            </div>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <RadarChart data={data} outerRadius="72%">
                <PolarGrid stroke="hsl(var(--border))" strokeDasharray="3 3" />
                <PolarAngleAxis
                  dataKey="axis"
                  tick={{ fill: "#8A92A6", fontSize: 12, fontFamily: "Inter, sans-serif" }}
                />
                <PolarRadiusAxis
                  angle={30}
                  domain={[0, 100]}
                  stroke="hsl(var(--border))"
                  tick={{ fill: "#8A92A6", fontSize: 10 }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "hsl(var(--card))",
                    borderColor: "hsl(var(--border))",
                    borderRadius: "8px",
                    fontSize: "12px",
                    color: "hsl(var(--foreground))",
                  }}
                />
                <Radar
                  name="Industry Benchmark"
                  dataKey="benchmark"
                  stroke="#08B1BA"
                  fill="#08B1BA"
                  fillOpacity={0.12}
                  strokeDasharray="4 4"
                  strokeWidth={2}
                />
                <Radar
                  name="Candidate Score"
                  dataKey="score"
                  stroke="#3A57E8"
                  fill="#3A57E8"
                  fillOpacity={0.25}
                  strokeWidth={2.5}
                />
              </RadarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Dimension Breakdown Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {dimensions.map((dim) => {
          const Icon = dim.icon;
          return (
            <div
              key={dim.name}
              className="hope-card p-4 flex flex-col justify-between"
            >
              <div>
                <div className="flex items-start justify-between mb-3">
                  <div className="flex items-center gap-2.5">
                    <div
                      className="p-2 rounded-lg"
                      style={{ backgroundColor: `${dim.color}18`, color: dim.color }}
                    >
                      <Icon className="size-4" />
                    </div>
                    <div>
                      <h4 className="text-xs font-bold text-foreground">{dim.name}</h4>
                      <span className="text-[11px] text-muted-foreground">
                        Weight: {dim.weight}
                      </span>
                    </div>
                  </div>
                  <div className="text-right font-display">
                    <div className="text-lg font-bold text-foreground">
                      {dim.score.toFixed(1)}
                    </div>
                  </div>
                </div>

                <div className="w-full bg-muted rounded-full h-2 mb-2.5 overflow-hidden">
                  <div
                    className="h-2 rounded-full transition-all duration-300"
                    style={{
                      width: `${Math.min(100, Math.max(0, dim.score))}%`,
                      backgroundColor: dim.color,
                    }}
                  />
                </div>
              </div>

              <p className="text-xs text-muted-foreground leading-relaxed">{dim.desc}</p>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export default ScorecardRadar;
