import React, { useEffect, useState } from "react";
import {
  Printer,
  Award,
  ArrowLeft,
  AlertTriangle,
  RefreshCw,
  TrendingUp,
} from "lucide-react";
import { api } from "../api/client";
import { Scorecard, Submission } from "../types";
import { ScorecardRadar } from "../components/ScorecardRadar";
import { Button } from "@/components/ui/button";

interface AssessmentReportProps {
  submissionId: string;
  onNavigateToDetail: () => void;
}

export const AssessmentReport: React.FC<AssessmentReportProps> = ({
  submissionId,
  onNavigateToDetail,
}) => {
  const [submission, setSubmission] = useState<Submission | null>(null);
  const [scorecard, setScorecard] = useState<Scorecard | null>(null);
  const [loading, setLoading] = useState(true);
  const [recomputing, setRecomputing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    try {
      setLoading(true);
      setError(null);
      const [sub, sc] = await Promise.all([
        api.submissions.get(submissionId),
        api.submissions.getScorecard(submissionId),
      ]);
      setSubmission(sub);
      setScorecard(sc);
    } catch (err: any) {
      setError(err.message || "Failed to load scorecard assessment");
    } finally {
      setLoading(false);
    }
  };

  const handleRecompute = async () => {
    try {
      setRecomputing(true);
      const sc = await api.submissions.recomputeScorecard(submissionId);
      setScorecard(sc);
    } catch (err: any) {
      setError(err.message || "Failed to recompute scorecard");
    } finally {
      setRecomputing(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [submissionId]);

  if (loading) {
    return (
      <div className="max-w-7xl mx-auto px-6 py-20 text-center">
        <div className="w-8 h-8 border-2 border-primary border-t-transparent rounded-full animate-spin mx-auto mb-3" />
        <div className="text-xs font-mono text-muted-foreground">
          Computing 5-dimension candidate scorecard...
        </div>
      </div>
    );
  }

  if (error || !scorecard || !submission) {
    return (
      <div className="max-w-7xl mx-auto px-6 py-16 text-center text-destructive">
        <AlertTriangle className="w-8 h-8 mx-auto mb-2 opacity-80" />
        <div className="text-base font-semibold text-foreground mb-1">
          {error || "Scorecard could not be loaded"}
        </div>
        <div className="text-xs text-muted-foreground mb-4">
          The analysis pipeline may still be evaluating artifacts.
        </div>
        <div className="flex items-center justify-center gap-2">
          <Button variant="outline" size="sm" onClick={loadData} className="text-xs">
            Retry
          </Button>
          <Button variant="secondary" size="sm" onClick={onNavigateToDetail} className="text-xs">
            Return to Code Studio
          </Button>
        </div>
      </div>
    );
  }

  const coordinates = (
    scorecard.radar_coordinates && scorecard.radar_coordinates.length > 0
      ? scorecard.radar_coordinates
      : [
          { axis: "Security", score: scorecard.security_score ?? 85, benchmark: 85 },
          { axis: "Maintainability", score: scorecard.maintainability_score ?? 80, benchmark: 80 },
          { axis: "Efficiency", score: scorecard.efficiency_score ?? 75, benchmark: 75 },
          { axis: "Architecture", score: scorecard.architecture_score ?? 80, benchmark: 80 },
          { axis: "Edge-Cases", score: scorecard.edge_case_score ?? 70, benchmark: 70 },
        ]
  ).map((item: any) => {
    const axis = item.axis || item.dimension || "Metric";
    const score = typeof item.score === "number" ? item.score : 0;
    const benchmark = typeof item.benchmark === "number" ? item.benchmark : 80;
    return {
      axis,
      score,
      benchmark,
      diff: score - benchmark,
    };
  });

  return (
    <div className="max-w-7xl mx-auto space-y-6">
      {/* Top Action Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={onNavigateToDetail}
            className="p-2.5 rounded-lg bg-card border border-border text-muted-foreground hover:text-primary hover:bg-secondary transition-colors"
            title="Switch to Findings View"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <div>
            <div className="flex items-center gap-1.5 text-xs uppercase tracking-wider text-primary font-semibold">
              <Award className="w-4 h-4" />
              <span>Security Evaluation &amp; Scorecard</span>
            </div>
            <h1 className="text-xl sm:text-2xl font-bold font-display text-foreground tracking-tight">
              5D Code Quality &amp; Verification Radar
            </h1>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <Button
            variant="outline"
            size="sm"
            onClick={handleRecompute}
            disabled={recomputing}
            className="text-xs h-9 gap-1.5 border-border"
            title="Recalculate deterministic metrics from current findings and AST"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-primary ${recomputing ? "animate-spin" : ""}`} />
            <span>Recalculate</span>
          </Button>

          <Button
            size="sm"
            onClick={() => window.print()}
            className="text-xs h-9 gap-1.5 font-semibold bg-[#3A57E8] hover:bg-[#344ED1] text-white shadow-hope-primary"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>Print Report</span>
          </Button>
        </div>
      </div>

      {/* Candidate Overview Pill Bar */}
      <div className="hope-card p-5 grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
        <div>
          <span className="text-muted-foreground block text-[11px] uppercase font-semibold">
            Submission ID
          </span>
          <span className="text-foreground font-mono font-semibold mt-0.5 block">
            {submission.id.slice(0, 16)}...
          </span>
        </div>
        <div>
          <span className="text-muted-foreground block text-[11px] uppercase font-semibold">
            Language
          </span>
          <span className="text-primary font-semibold uppercase mt-0.5 block">
            {submission.language}
          </span>
        </div>
        <div>
          <span className="text-muted-foreground block text-[11px] uppercase font-semibold">
            Timestamp
          </span>
          <span className="text-foreground mt-0.5 block">
            {new Date(scorecard.created_at).toLocaleString()}
          </span>
        </div>
        <div>
          <span className="text-muted-foreground block text-[11px] uppercase font-semibold">
            Engine Standard
          </span>
          <span className="text-[#1AA053] dark:text-emerald-400 font-semibold mt-0.5 block">
            Deterministic AST ∥ Docker
          </span>
        </div>
      </div>

      {/* 5-Axis Radar Chart & Breakdown Cards */}
      <ScorecardRadar scorecard={scorecard} />

      {/* Comparative Clean-Code Benchmarks Table */}
      <div className="hope-card overflow-hidden">
        <div className="p-5 border-b border-border flex items-center justify-between">
          <div>
            <h3 className="font-bold font-display text-base text-foreground flex items-center gap-2">
              <TrendingUp className="w-4 h-4 text-primary" />
              <span>Comparative Dimension Benchmarks</span>
            </h3>
            <p className="text-xs text-muted-foreground mt-0.5">
              Comparison of deterministic metrics against production engineering standards.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-muted/50 dark:bg-secondary/70 text-muted-foreground uppercase text-[11px] font-semibold tracking-wider border-b border-border">
              <tr>
                <th className="px-5 py-3.5">Evaluation Dimension</th>
                <th className="px-5 py-3.5">Candidate Score</th>
                <th className="px-5 py-3.5">Benchmark</th>
                <th className="px-5 py-3.5">Variance</th>
                <th className="px-5 py-3.5 text-right">Assessment</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-foreground">
              {coordinates.map((item) => {
                const isPositive = item.diff >= 0;

                return (
                  <tr key={item.axis} className="hover:bg-secondary/40 transition-colors">
                    <td className="px-5 py-3.5 font-semibold">{item.axis}</td>
                    <td className="px-5 py-3.5 font-mono font-bold text-sm">
                      {item.score.toFixed(1)} / 100
                    </td>
                    <td className="px-5 py-3.5 font-mono text-muted-foreground">
                      {item.benchmark.toFixed(1)} / 100
                    </td>
                    <td className="px-5 py-3.5">
                      <span
                        className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-mono font-bold ${
                          isPositive
                            ? "bg-[#1AA053]/15 text-[#1AA053] dark:text-emerald-400"
                            : "bg-[#C03221]/15 text-[#C03221] dark:text-[#FC5A5A]"
                        }`}
                      >
                        {isPositive ? `+${item.diff.toFixed(1)}` : item.diff.toFixed(1)}
                      </span>
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      {item.score >= 85 ? (
                        <span className="text-[#1AA053] dark:text-emerald-400 font-semibold">
                          Exceeds Standard
                        </span>
                      ) : item.score >= 70 ? (
                        <span className="text-primary font-medium">Meets Standard</span>
                      ) : (
                        <span className="text-[#C03221] dark:text-[#FC5A5A] font-semibold">
                          Needs Refactoring
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
