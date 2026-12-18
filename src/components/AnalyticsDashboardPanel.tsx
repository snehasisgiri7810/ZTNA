import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AppWindow,
  ArrowRight,
  Download,
  RefreshCw,
  Search,
  ShieldAlert,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  AnalyticsOverviewResponse,
  AnalyticsTimeRange,
  InternalAppId,
  TrustTrendPoint,
} from '../../shared/types';
import type { OverviewJumpSection } from './OverviewDashboardPanel';

interface AnalyticsDashboardPanelProps {
  refreshSignal: number;
  onJumpSection: (section: OverviewJumpSection) => void;
  onError: (msg: string) => void;
}

type AppFilter = 'all' | InternalAppId;
type TableTab = 'requests' | 'violations';

function formatShortTimestamp(ts: number): string {
  return new Date(ts).toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function escapeCsvCell(value: string | number): string {
  const str = String(value);
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replaceAll('"', '""')}"`;
  }
  return str;
}

export function AnalyticsDashboardPanel({
  refreshSignal,
  onJumpSection,
  onError,
}: AnalyticsDashboardPanelProps) {
  const [range, setRange] = useState<AnalyticsTimeRange>('7d');
  const [appFilter, setAppFilter] = useState<AppFilter>('all');
  const [data, setData] = useState<AnalyticsOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Interactive chart series visibility & hover index
  const [showTrust, setShowTrust] = useState(true);
  const [showPosture, setShowPosture] = useState(true);
  const [showRisk, setShowRisk] = useState(true);
  const [hoveredTrendIndex, setHoveredTrendIndex] = useState<number | null>(null);
  const [hoveredViolationBucket, setHoveredViolationBucket] = useState<number | null>(null);

  // Bottom table state
  const [tableTab, setTableTab] = useState<TableTab>('requests');
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('all');

  const loadAnalytics = useCallback(
    async (selectedRange: AnalyticsTimeRange, silent = false) => {
      if (!silent) setLoading(true);
      else setRefreshing(true);
      try {
        const res = await api.getAnalyticsOverview(selectedRange);
        setData(res);
      } catch (err) {
        onError(err instanceof Error ? err.message : 'Failed to load analytics telemetry.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [onError],
  );

  useEffect(() => {
    void loadAnalytics(range, data !== null);
  }, [range, refreshSignal]);

  const filteredRequests = useMemo(() => {
    if (!data) return [];
    const q = searchQuery.trim().toLowerCase();
    return data.recentAccessRequests.filter((req) => {
      if (appFilter !== 'all' && req.appId !== appFilter) return false;
      if (statusFilter !== 'all' && req.status !== statusFilter) return false;
      if (!q) return true;
      return (
        req.appName.toLowerCase().includes(q) ||
        req.userDisplayName.toLowerCase().includes(q) ||
        req.userEmail.toLowerCase().includes(q) ||
        req.justification.toLowerCase().includes(q)
      );
    });
  }, [data, appFilter, statusFilter, searchQuery]);

  const filteredViolations = useMemo(() => {
    if (!data) return [];
    const q = searchQuery.trim().toLowerCase();
    return data.recentViolations.filter((v) => {
      if (appFilter !== 'all') {
        const haystack = `${v.source} ${v.detail}`.toLowerCase();
        if (!haystack.includes(appFilter)) return false;
      }
      if (statusFilter !== 'all' && v.outcome !== statusFilter) return false;
      if (!q) return true;
      return (
        v.category.toLowerCase().includes(q) ||
        v.userEmail.toLowerCase().includes(q) ||
        v.source.toLowerCase().includes(q) ||
        v.detail.toLowerCase().includes(q)
      );
    });
  }, [data, appFilter, statusFilter, searchQuery]);

  function handleExportCsv() {
    if (!data) return;
    const rows: string[] = [
      'Section,Timestamp,MetricOrTarget,CategoryOrStatus,ValueOrOutcome,Detail',
    ];
    for (const pt of data.trustTrend) {
      rows.push(
        [
          'TrustTrend',
          new Date(pt.timestamp).toISOString(),
          pt.eventSource,
          `Posture ${pt.postureAvg}/100 | Risk ${pt.riskAvg}/100`,
          `${pt.fleetTrustScore}/100`,
          pt.note || '',
        ]
          .map(escapeCsvCell)
          .join(','),
      );
    }
    for (const req of data.recentAccessRequests) {
      rows.push(
        [
          'AppAccessRequest',
          new Date(req.createdAt).toISOString(),
          req.appName,
          req.userEmail,
          req.status,
          req.justification,
        ]
          .map(escapeCsvCell)
          .join(','),
      );
    }
    for (const vio of data.recentViolations) {
      rows.push(
        [
          'PolicyViolation',
          new Date(vio.timestamp).toISOString(),
          vio.source,
          vio.category,
          vio.outcome,
          vio.detail,
        ]
          .map(escapeCsvCell)
          .join(','),
      );
    }

    const blob = new Blob([rows.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `zerogate-analytics-${data.range}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  // SVG Chart Geometry for Trust Trend
  const chartW = 840;
  const chartH = 240;
  const padL = 40;
  const padR = 18;
  const padT = 18;
  const padB = 34;
  const plotW = chartW - padL - padR;
  const plotH = chartH - padT - padB;

  const trendPoints = data?.trustTrend ?? [];
  const activePoint: TrustTrendPoint | null =
    trendPoints.length > 0
      ? trendPoints[hoveredTrendIndex ?? trendPoints.length - 1] ?? trendPoints[trendPoints.length - 1]
      : null;

  function pointX(idx: number, total: number): number {
    if (total <= 1) return padL + plotW / 2;
    return padL + (idx / (total - 1)) * plotW;
  }

  function pointY(value: number): number {
    const clamped = Math.max(0, Math.min(100, value));
    return padT + plotH - (clamped / 100) * plotH;
  }

  function buildLinePath(values: number[]): string {
    if (values.length === 0) return '';
    return values
      .map((val, idx) => `${idx === 0 ? 'M' : 'L'} ${pointX(idx, values.length).toFixed(1)} ${pointY(val).toFixed(1)}`)
      .join(' ');
  }

  function buildAreaPath(values: number[]): string {
    if (values.length === 0) return '';
    const line = buildLinePath(values);
    const lastX = pointX(values.length - 1, values.length).toFixed(1);
    const firstX = pointX(0, values.length).toFixed(1);
    const baseY = (padT + plotH).toFixed(1);
    return `${line} L ${lastX} ${baseY} L ${firstX} ${baseY} Z`;
  }

  const trustPath = buildLinePath(trendPoints.map((p) => p.fleetTrustScore));
  const trustAreaPath = buildAreaPath(trendPoints.map((p) => p.fleetTrustScore));
  const posturePath = buildLinePath(trendPoints.map((p) => p.postureAvg));
  const riskPath = buildLinePath(trendPoints.map((p) => p.riskAvg));

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[0, 1, 2, 3].map((idx) => (
            <div
              key={idx}
              className="bg-white border border-slate-200 rounded-xl p-4 h-24 animate-pulse"
            />
          ))}
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-6 h-80 animate-pulse" />
      </div>
    );
  }

  if (!data) {
    return (
      <section className="bg-white border border-slate-200 rounded-xl p-8 text-center space-y-3">
        <p className="text-sm font-medium text-slate-800">Analytics telemetry unavailable.</p>
        <button
          type="button"
          onClick={() => void loadAnalytics(range)}
          className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800"
        >
          Retry Loading Analytics
        </button>
      </section>
    );
  }

  const maxViolationBucket = Math.max(
    4,
    ...data.violationTrend.map((b) => b.total),
  );
  const maxAppActivity = Math.max(
    4,
    ...data.appAccessBreakdown.map((a) => a.totalActivity),
  );

  const selectedBucket =
    hoveredViolationBucket !== null ? data.violationTrend[hoveredViolationBucket] || null : null;

  return (
    <div className="space-y-6">
      {/* Top Filter & Export Toolbar */}
      <section className="bg-white border border-slate-200 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          {/* Time Range Switcher */}
          <div
            className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg"
            role="group"
            aria-label="Analytics time window"
          >
            {(
              [
                { id: '24h', label: 'Last 24h' },
                { id: '7d', label: 'Last 7d' },
                { id: '30d', label: 'Last 30d' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                aria-pressed={range === opt.id}
                onClick={() => {
                  setHoveredTrendIndex(null);
                  setHoveredViolationBucket(null);
                  setRange(opt.id);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  range === opt.id
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* App Scope Filter */}
          <div
            className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg"
            role="group"
            aria-label="Filter by application"
          >
            {(
              [
                { id: 'all', label: 'All Apps' },
                { id: 'hr', label: 'HR Portal' },
                { id: 'finance', label: 'Finance Ledger' },
                { id: 'devops', label: 'DevOps Prod' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                aria-pressed={appFilter === opt.id}
                onClick={() => setAppFilter(opt.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  appFilter === opt.id
                    ? 'bg-slate-900 text-white shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={refreshing}
            onClick={() => void loadAnalytics(range, true)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            Download CSV
          </button>
        </div>
      </section>

      {/* 4-Column KPI Summary Row */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <p className="text-xs text-slate-500">Fleet Trust Score</p>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-mono font-bold tabular-nums text-slate-900">
              {data.summary.currentTrustScore}/100
            </span>
            <span
              className={`inline-flex items-center gap-0.5 text-xs font-mono font-semibold tabular-nums ${
                data.summary.trustScoreDelta >= 0 ? 'text-green-700' : 'text-red-700'
              }`}
            >
              {data.summary.trustScoreDelta >= 0 ? (
                <TrendingUp className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <TrendingDown className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              {data.summary.trustScoreDelta >= 0
                ? `+${data.summary.trustScoreDelta}`
                : data.summary.trustScoreDelta}{' '}
              pts
            </span>
          </div>
          <p className="text-xs text-slate-500">
            Weighted posture &amp; session risk ({range})
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <p className="text-xs text-slate-500">Fleet Endpoint Posture Avg</p>
          <p className="text-2xl font-mono font-bold tabular-nums text-slate-900">
            {data.summary.avgPostureScore}/100
          </p>
          <p className="text-xs text-slate-500">
            Live baseline across registered endpoints
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <p className="text-xs text-slate-500">Application Access Requests</p>
          <p className="text-2xl font-mono font-bold tabular-nums text-slate-900">
            {data.summary.totalAppRequests}
          </p>
          <p className="text-xs text-slate-500 tabular-nums">
            {data.summary.pendingRequests} pending · {data.summary.approvalRatePercent}% approval rate
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <p className="text-xs text-slate-500">Policy Violations ({range})</p>
          <p className="text-2xl font-mono font-bold tabular-nums text-red-700">
            {data.summary.totalPolicyViolations}
          </p>
          <p className="text-xs text-slate-500 tabular-nums">
            {data.summary.blockedRequests} blocked proxy / PEP denials
          </p>
        </div>
      </section>

      {/* Primary Hero Chart: Historical Trust Score Trends Over Time */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-100 pb-3">
          <div>
            <h2 className="font-display text-sm font-semibold text-slate-900">
              Historical Trust Score &amp; Posture Trends Over Time
            </h2>
            <p className="text-xs text-slate-500">
              Combines historical fleet snapshots with live posture updates, PEP evaluations, and proxy enforcement
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              aria-pressed={showTrust}
              onClick={() => setShowTrust((v) => !v)}
              className={`px-2.5 py-1 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                showTrust
                  ? 'bg-teal-50 text-teal-900 border-teal-300'
                  : 'bg-white text-slate-500 border-slate-200'
              }`}
            >
              Fleet Trust Score
            </button>
            <button
              type="button"
              aria-pressed={showPosture}
              onClick={() => setShowPosture((v) => !v)}
              className={`px-2.5 py-1 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                showPosture
                  ? 'bg-slate-100 text-slate-900 border-slate-300'
                  : 'bg-white text-slate-500 border-slate-200'
              }`}
            >
              Posture Avg
            </button>
            <button
              type="button"
              aria-pressed={showRisk}
              onClick={() => setShowRisk((v) => !v)}
              className={`px-2.5 py-1 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                showRisk
                  ? 'bg-red-50 text-red-800 border-red-200'
                  : 'bg-white text-slate-500 border-slate-200'
              }`}
            >
              Risk Index
            </button>
          </div>
        </div>

        {/* Active / Hovered Point Summary Strip */}
        {activePoint && (
          <div className="bg-slate-50 border border-slate-200 rounded-lg px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono font-semibold text-slate-900">
                {formatShortTimestamp(activePoint.timestamp)}
              </span>
              <span className="text-slate-400" aria-hidden="true">·</span>
              <span className="text-slate-700">{activePoint.note || activePoint.eventSource}</span>
            </div>
            <div className="flex flex-wrap items-center gap-4 font-mono tabular-nums">
              <span className="text-teal-800 font-semibold">
                Trust {activePoint.fleetTrustScore}/100
              </span>
              <span className="text-slate-700">
                Posture {activePoint.postureAvg}/100
              </span>
              <span className="text-red-700">
                Risk {activePoint.riskAvg}/100
              </span>
            </div>
          </div>
        )}

        {/* Responsive SVG Line & Area Chart */}
        <div className="w-full overflow-x-auto">
          <svg
            viewBox={`0 0 ${chartW} ${chartH}`}
            className="w-full min-w-[540px] h-60 select-none"
            role="img"
            aria-label="Historical trust score, posture average, and risk index line chart"
            onMouseLeave={() => setHoveredTrendIndex(null)}
          >
            <defs>
              <linearGradient id="zg-trust-fill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#0f766e" stopOpacity="0.18" />
                <stop offset="100%" stopColor="#0f766e" stopOpacity="0.01" />
              </linearGradient>
            </defs>

            {/* Y-Axis Gridlines */}
            {[0, 25, 50, 75, 100].map((tick) => {
              const y = pointY(tick);
              return (
                <g key={tick}>
                  <line
                    x1={padL}
                    y1={y}
                    x2={chartW - padR}
                    y2={y}
                    stroke="#e2e8f0"
                    strokeWidth="1"
                  />
                  <text
                    x={padL - 8}
                    y={y + 4}
                    textAnchor="end"
                    className="fill-slate-400 text-[10px] font-mono"
                  >
                    {tick}
                  </text>
                </g>
              );
            })}

            {/* Area Fill under Fleet Trust Score */}
            {showTrust && trustAreaPath && (
              <path d={trustAreaPath} fill="url(#zg-trust-fill)" />
            )}

            {/* Posture Avg Dashed Line */}
            {showPosture && posturePath && (
              <path
                d={posturePath}
                fill="none"
                stroke="#334155"
                strokeWidth="2"
                strokeDasharray="5 4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            )}

            {/* Risk Index Line */}
            {showRisk && riskPath && (
              <path
                d={riskPath}
                fill="none"
                stroke="#dc2626"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            )}

            {/* Fleet Trust Score Primary Line */}
            {showTrust && trustPath && (
              <path
                d={trustPath}
                fill="none"
                stroke="#0f766e"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            )}

            {/* Active Crosshair */}
            {activePoint && trendPoints.length > 0 && (
              <line
                x1={pointX(
                  hoveredTrendIndex ?? trendPoints.length - 1,
                  trendPoints.length,
                )}
                y1={padT}
                x2={pointX(
                  hoveredTrendIndex ?? trendPoints.length - 1,
                  trendPoints.length,
                )}
                y2={padT + plotH}
                stroke="#94a3b8"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
            )}

            {/* Interactive Nodes & X-Axis Labels */}
            {trendPoints.map((pt, idx) => {
              const x = pointX(idx, trendPoints.length);
              const isSelected = (hoveredTrendIndex ?? trendPoints.length - 1) === idx;
              const labelStep = Math.max(1, Math.ceil(trendPoints.length / 7));
              const showLabel = idx === 0 || idx === trendPoints.length - 1 || idx % labelStep === 0;

              return (
                <g key={pt.id}>
                  {showLabel && (
                    <text
                      x={x}
                      y={chartH - 10}
                      textAnchor="middle"
                      className="fill-slate-500 text-[10px] font-mono"
                    >
                      {pt.label}
                    </text>
                  )}

                  {showTrust && (
                    <circle
                      cx={x}
                      cy={pointY(pt.fleetTrustScore)}
                      r={isSelected ? 5 : 3}
                      fill={isSelected ? '#0f766e' : '#ffffff'}
                      stroke="#0f766e"
                      strokeWidth="2"
                    />
                  )}
                  {showPosture && (
                    <circle
                      cx={x}
                      cy={pointY(pt.postureAvg)}
                      r={isSelected ? 4 : 2.5}
                      fill={isSelected ? '#334155' : '#ffffff'}
                      stroke="#334155"
                      strokeWidth="1.5"
                    />
                  )}
                  {showRisk && (
                    <circle
                      cx={x}
                      cy={pointY(pt.riskAvg)}
                      r={isSelected ? 4 : 2.5}
                      fill={isSelected ? '#dc2626' : '#ffffff'}
                      stroke="#dc2626"
                      strokeWidth="1.5"
                    />
                  )}

                  {/* Wide invisible hover target */}
                  <rect
                    x={x - Math.max(12, plotW / Math.max(2, trendPoints.length) / 2)}
                    y={padT}
                    width={Math.max(24, plotW / Math.max(2, trendPoints.length))}
                    height={plotH}
                    fill="transparent"
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredTrendIndex(idx)}
                  />
                </g>
              );
            })}
          </svg>
        </div>
      </section>

      {/* Middle Analytical Row: Application Access Requests vs Policy Violations */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: Application Access Requests & Proxy Traffic */}
        <section className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-4 flex flex-col justify-between">
          <div className="space-y-4">
            <div className="flex items-center justify-between gap-3 border-b border-slate-100 pb-3">
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Application Access Requests &amp; Proxy Decisions
                </h2>
                <p className="text-xs text-slate-500">
                  Entitlement workflows and live ZTNA gateway allows vs blocks by app
                </p>
              </div>
              <button
                type="button"
                onClick={() => onJumpSection('portal')}
                className="inline-flex items-center gap-1 text-xs font-semibold text-teal-800 hover:underline whitespace-nowrap shrink-0"
              >
                Open Portal
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>

            <div className="space-y-3">
              {data.appAccessBreakdown.map((app) => {
                const isHighlighted = appFilter === 'all' || appFilter === app.appId;
                const allowPlusApproved = app.approvedCount + app.proxiedAllows;
                const deniedPlusRejected = app.rejectedCount + app.proxiedDenies;
                const allowWidth = Math.round((allowPlusApproved / maxAppActivity) * 100);
                const pendingWidth = Math.round((app.pendingCount / maxAppActivity) * 100);
                const denyWidth = Math.round((deniedPlusRejected / maxAppActivity) * 100);

                return (
                  <div
                    key={app.appId}
                    className={`p-3.5 rounded-lg border transition-opacity ${
                      isHighlighted
                        ? 'border-slate-200 bg-slate-50/70'
                        : 'border-slate-100 bg-slate-50/40 opacity-50'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <p className="text-xs font-semibold text-slate-900">{app.appName}</p>
                        <p className="text-[11px] text-slate-500">{app.category}</p>
                      </div>
                      <span className="text-xs font-mono font-semibold text-slate-900 tabular-nums whitespace-nowrap">
                        {app.totalActivity} events
                      </span>
                    </div>

                    {/* Stacked Horizontal SVG Bar */}
                    <svg
                      viewBox="0 0 100 6"
                      preserveAspectRatio="none"
                      className="mt-2.5 h-2.5 w-full rounded-full overflow-hidden bg-slate-200"
                      role="img"
                      aria-label={`${app.appName}: ${allowPlusApproved} allowed or approved, ${app.pendingCount} pending, ${deniedPlusRejected} blocked or rejected`}
                    >
                      <rect x="0" y="0" width="100" height="6" fill="#e2e8f0" />
                      {allowWidth > 0 && (
                        <rect x="0" y="0" width={allowWidth} height="6" fill="#0f766e" />
                      )}
                      {pendingWidth > 0 && (
                        <rect x={allowWidth} y="0" width={pendingWidth} height="6" fill="#f59e0b" />
                      )}
                      {denyWidth > 0 && (
                        <rect
                          x={allowWidth + pendingWidth}
                          y="0"
                          width={denyWidth}
                          height="6"
                          fill="#dc2626"
                        />
                      )}
                    </svg>

                    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-slate-600">
                      <span>Approved/Allowed: {allowPlusApproved}</span>
                      <span>Pending: {app.pendingCount}</span>
                      <span className={deniedPlusRejected > 0 ? 'text-red-700 font-semibold' : ''}>
                        Blocked/Rejected: {deniedPlusRejected}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center gap-4 text-[11px] text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-teal-700 inline-block" aria-hidden="true" />
              Approved / Proxied Allow
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-amber-500 inline-block" aria-hidden="true" />
              Pending Approval
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-red-600 inline-block" aria-hidden="true" />
              Blocked / Rejected
            </span>
          </div>
        </section>

        {/* Right: Policy Violations Over Time & By Category */}
        <section className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-4 flex flex-col justify-between">
          <div className="space-y-4">
            <div className="flex items-center justify-between gap-3 border-b border-slate-100 pb-3">
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Policy Violations &amp; Enforcement Denials
                </h2>
                <p className="text-xs text-slate-500">
                  Stacked enforcement counts across posture, network, RBAC/MFA, and DLP
                </p>
              </div>
              <button
                type="button"
                onClick={() => onJumpSection('secops')}
                className="inline-flex items-center gap-1 text-xs font-semibold text-teal-800 hover:underline whitespace-nowrap shrink-0"
              >
                SecOps Triage
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>

            {/* Stacked SVG Bar Chart for Violations */}
            <div className="bg-slate-50 border border-slate-200 rounded-lg p-3">
              <div className="flex items-center justify-between text-[11px] text-slate-600 mb-2 min-h-[18px]">
                {selectedBucket ? (
                  <span className="font-mono tabular-nums">
                    {selectedBucket.label}: {selectedBucket.total} violations (Posture{' '}
                    {selectedBucket.postureDeficit} · Net {selectedBucket.networkContext} · MFA{' '}
                    {selectedBucket.rbacOrMfa} · DLP {selectedBucket.threatOrDlp})
                  </span>
                ) : (
                  <span>Hover any time bucket to inspect category breakdown</span>
                )}
              </div>

              <svg
                viewBox="0 0 480 148"
                className="w-full h-36"
                role="img"
                aria-label="Stacked bar chart of policy violations over time"
                onMouseLeave={() => setHoveredViolationBucket(null)}
              >
                {[0, 0.5, 1].map((frac) => {
                  const y = 12 + (1 - frac) * 102;
                  const val = Math.round(maxViolationBucket * frac);
                  return (
                    <g key={frac}>
                      <line x1="28" y1={y} x2="468" y2={y} stroke="#e2e8f0" strokeWidth="1" />
                      <text x="22" y={y + 3} textAnchor="end" className="fill-slate-400 text-[9px] font-mono">
                        {val}
                      </text>
                    </g>
                  );
                })}

                {data.violationTrend.map((bucket, idx) => {
                  const count = data.violationTrend.length;
                  const colW = (468 - 34) / count;
                  const barW = Math.min(34, colW * 0.56);
                  const x = 34 + idx * colW + (colW - barW) / 2;
                  const scale = 102 / maxViolationBucket;

                  const hPosture = bucket.postureDeficit * scale;
                  const hNet = bucket.networkContext * scale;
                  const hMfa = bucket.rbacOrMfa * scale;
                  const hDlp = bucket.threatOrDlp * scale;

                  const yBase = 114;
                  const yPosture = yBase - hPosture;
                  const yNet = yPosture - hNet;
                  const yMfa = yNet - hMfa;
                  const yDlp = yMfa - hDlp;

                  return (
                    <g
                      key={bucket.label + idx}
                      className="cursor-pointer"
                      onMouseEnter={() => setHoveredViolationBucket(idx)}
                    >
                      {hPosture > 0 && (
                        <rect x={x} y={yPosture} width={barW} height={hPosture} fill="#0f766e" rx="1" />
                      )}
                      {hNet > 0 && (
                        <rect x={x} y={yNet} width={barW} height={hNet} fill="#d97706" rx="1" />
                      )}
                      {hMfa > 0 && (
                        <rect x={x} y={yMfa} width={barW} height={hMfa} fill="#334155" rx="1" />
                      )}
                      {hDlp > 0 && (
                        <rect x={x} y={yDlp} width={barW} height={hDlp} fill="#dc2626" rx="1" />
                      )}
                      <text
                        x={x + barW / 2}
                        y="134"
                        textAnchor="middle"
                        className={`text-[9px] font-mono ${
                          hoveredViolationBucket === idx ? 'fill-slate-900 font-semibold' : 'fill-slate-500'
                        }`}
                      >
                        {bucket.label}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Category Breakdown List */}
            <div className="space-y-2">
              {data.violationCategories.map((cat) => {
                const fillHex =
                  cat.category.includes('DLP')
                    ? '#dc2626'
                    : cat.category.includes('Geo')
                      ? '#d97706'
                      : cat.category.includes('Posture')
                        ? '#0f766e'
                        : '#334155';
                return (
                  <div key={cat.category} className="space-y-1 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-medium text-slate-800">{cat.category}</span>
                      <span className="font-mono text-slate-600 tabular-nums">
                        {cat.count} ({cat.sharePercent}%)
                      </span>
                    </div>
                    <svg
                      viewBox="0 0 100 4"
                      preserveAspectRatio="none"
                      className="h-1.5 w-full rounded-full overflow-hidden bg-slate-100"
                      aria-hidden="true"
                    >
                      <rect x="0" y="0" width="100" height="4" fill="#f1f5f9" />
                      <rect
                        x="0"
                        y="0"
                        width={Math.max(4, cat.sharePercent)}
                        height="4"
                        fill={fillHex}
                      />
                    </svg>
                  </div>
                );
              })}
            </div>
          </div>
        </section>
      </div>

      {/* Bottom High-Density Records Table: Access Requests & Policy Violations */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg" role="group" aria-label="Telemetry record table">
            <button
              type="button"
              aria-pressed={tableTab === 'requests'}
              onClick={() => {
                setTableTab('requests');
                setStatusFilter('all');
              }}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                tableTab === 'requests'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <AppWindow className="w-3.5 h-3.5" aria-hidden="true" />
              App Access Requests ({filteredRequests.length})
            </button>
            <button
              type="button"
              aria-pressed={tableTab === 'violations'}
              onClick={() => {
                setTableTab('violations');
                setStatusFilter('all');
              }}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                tableTab === 'violations'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
              Policy Violations ({filteredViolations.length})
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                aria-label="Filter analytics records"
                placeholder="Search user, app, or detail..."
                className="pl-8 pr-3 py-1.5 text-xs border border-slate-300 rounded-lg bg-white w-56"
              />
            </div>

            <select
              aria-label="Filter record status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg bg-white text-slate-800"
            >
              <option value="all">All Statuses</option>
              {tableTab === 'requests' ? (
                <>
                  <option value="pending">Pending</option>
                  <option value="approved">Approved</option>
                  <option value="rejected">Rejected</option>
                </>
              ) : (
                <>
                  <option value="deny">Denied</option>
                  <option value="challenge">Step-Up Challenge</option>
                </>
              )}
            </select>
          </div>
        </div>

        {tableTab === 'requests' ? (
          filteredRequests.length === 0 ? (
            <div className="py-8 text-center space-y-2">
              <p className="text-xs text-slate-500">
                No application access requests match the current filters.
              </p>
              <button
                type="button"
                onClick={() => onJumpSection('portal')}
                className="px-3.5 py-1.5 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800"
              >
                Request App Access in Portal
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2.5 pr-4 font-medium">Requested At</th>
                    <th className="py-2.5 pr-4 font-medium">Identity</th>
                    <th className="py-2.5 pr-4 font-medium">Application</th>
                    <th className="py-2.5 pr-4 font-medium">Justification</th>
                    <th className="py-2.5 pr-4 font-medium text-right">Window</th>
                    <th className="py-2.5 text-right font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredRequests.map((req) => (
                    <tr key={req.id} className="hover:bg-slate-50">
                      <td className="py-2.5 pr-4 font-mono text-slate-600 tabular-nums whitespace-nowrap">
                        {formatShortTimestamp(req.createdAt)}
                      </td>
                      <td className="py-2.5 pr-4">
                        <p className="font-medium text-slate-900">{req.userDisplayName}</p>
                        <p className="font-mono text-[11px] text-slate-500">{req.userEmail}</p>
                      </td>
                      <td className="py-2.5 pr-4 font-medium text-slate-900 whitespace-nowrap">
                        {req.appName}
                      </td>
                      <td className="py-2.5 pr-4 text-slate-600 max-w-md truncate">
                        {req.justification}
                      </td>
                      <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                        {req.durationHours}h
                      </td>
                      <td className="py-2.5 text-right font-semibold capitalize whitespace-nowrap">
                        <span
                          className={
                            req.status === 'approved'
                              ? 'text-green-700'
                              : req.status === 'rejected'
                                ? 'text-red-700'
                                : 'text-amber-700'
                          }
                        >
                          {req.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        ) : filteredViolations.length === 0 ? (
          <div className="py-8 text-center space-y-2">
            <Activity className="w-5 h-5 text-slate-400 mx-auto" aria-hidden="true" />
            <p className="text-xs text-slate-500">
              No policy violations recorded matching the current filter criteria.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2.5 pr-4 font-medium">Timestamp</th>
                  <th className="py-2.5 pr-4 font-medium">Category</th>
                  <th className="py-2.5 pr-4 font-medium">Actor</th>
                  <th className="py-2.5 pr-4 font-medium">Policy Event</th>
                  <th className="py-2.5 text-right font-medium">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredViolations.map((vio) => (
                  <tr key={vio.id} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-4 font-mono text-slate-600 tabular-nums whitespace-nowrap">
                      {formatShortTimestamp(vio.timestamp)}
                    </td>
                    <td className="py-2.5 pr-4 font-medium text-slate-900 whitespace-nowrap">
                      {vio.category}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-600 whitespace-nowrap">
                      {vio.userEmail}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-700 max-w-lg truncate">
                      {vio.detail}
                    </td>
                    <td className="py-2.5 text-right font-mono font-semibold uppercase whitespace-nowrap">
                      <span className={vio.outcome === 'deny' ? 'text-red-700' : 'text-amber-700'}>
                        {vio.outcome}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
