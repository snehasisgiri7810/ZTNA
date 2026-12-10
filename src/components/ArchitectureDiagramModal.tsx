import { useEffect, useState } from 'react';
import {
  X,
  Play,
  Pause,
  ChevronLeft,
  ChevronRight,
  ShieldCheck,
  ShieldAlert,
  Lock,
  Cpu,
  KeyRound,
  Network,
  ScanEye,
  ScrollText,
} from 'lucide-react';
import {
  ARCHITECTURE_NODES,
  SCENARIO_TRACES,
  getNodeScenarioVerdict,
  getNodesForLens,
  type ArchitectureNodeId,
  type FlowLens,
  type PacketScenario,
  type VerdictTag,
} from '../data/architectureFlow';

interface ArchitectureDiagramModalProps {
  open: boolean;
  onClose: () => void;
  initialLens?: FlowLens;
}

const NODE_ICONS: Record<ArchitectureNodeId, typeof ShieldCheck> = {
  identity_endpoint: KeyRound,
  perimeter_fw_dns: ShieldAlert,
  pep_gateway: Lock,
  policy_engine: Cpu,
  policy_admin: ShieldCheck,
  ztna_proxy_sdp: Network,
  dlp_threat_engine: ScanEye,
  audit_siem: ScrollText,
};

function verdictLabelStyle(verdict: VerdictTag): string {
  switch (verdict) {
    case 'PASS':
      return 'text-green-700';
    case 'CHALLENGE':
      return 'text-amber-700';
    case 'BLOCK':
      return 'text-red-700';
    case 'LOG':
      return 'text-teal-800';
    default:
      return 'text-slate-400';
  }
}

export function ArchitectureDiagramModal({
  open,
  onClose,
  initialLens = 'full',
}: ArchitectureDiagramModalProps) {
  const [lens, setLens] = useState<FlowLens>(initialLens);
  const [scenario, setScenario] = useState<PacketScenario>('allow');
  const [selectedNodeId, setSelectedNodeId] = useState<ArchitectureNodeId>('pep_gateway');
  const [activeStepIndex, setActiveStepIndex] = useState<number>(0);
  const [playing, setPlaying] = useState<boolean>(false);

  const trace = SCENARIO_TRACES[scenario];
  const visibleNodeIds = new Set(getNodesForLens(lens).map((n) => n.id));
  const selectedNode =
    ARCHITECTURE_NODES.find((n) => n.id === selectedNodeId) ?? ARCHITECTURE_NODES[2];
  const currentStep = trace.steps[activeStepIndex] ?? trace.steps[0];
  const selectedNodeState = getNodeScenarioVerdict(selectedNode.id, scenario);

  useEffect(() => {
    if (!open) {
      setPlaying(false);
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  useEffect(() => {
    if (!open || !playing) return;
    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    const intervalMs = reducedMotion ? 2200 : 1400;
    const timer = setInterval(() => {
      setActiveStepIndex((prev) => {
        const next = (prev + 1) % trace.steps.length;
        setSelectedNodeId(trace.steps[next].nodeId);
        return next;
      });
    }, intervalMs);
    return () => clearInterval(timer);
  }, [open, playing, trace.steps]);

  function handleSelectScenario(nextScenario: PacketScenario) {
    setPlaying(false);
    setScenario(nextScenario);
    setActiveStepIndex(0);
    setSelectedNodeId(SCENARIO_TRACES[nextScenario].steps[0].nodeId);
  }

  function handleSelectLens(nextLens: FlowLens) {
    setLens(nextLens);
    const allowed = getNodesForLens(nextLens);
    if (!allowed.some((n) => n.id === selectedNodeId) && allowed[0]) {
      setSelectedNodeId(allowed[0].id);
    }
  }

  function handleStepJump(index: number) {
    setPlaying(false);
    const bounded = Math.max(0, Math.min(index, trace.steps.length - 1));
    setActiveStepIndex(bounded);
    setSelectedNodeId(trace.steps[bounded].nodeId);
  }

  function handleSelectNode(nodeId: ArchitectureNodeId) {
    setPlaying(false);
    setSelectedNodeId(nodeId);
    const matchingIdx = trace.steps.findIndex((s) => s.nodeId === nodeId);
    if (matchingIdx >= 0) {
      setActiveStepIndex(matchingIdx);
    }
  }

  if (!open) return null;

  const colNodes = [1, 2, 3, 4] as const;
  const planeHeaders: Record<1 | 2 | 3 | 4, string> = {
    1: 'Edge & Filter',
    2: 'PEP & Sessions',
    3: 'Engine & Proxy',
    4: 'SecOps & Audit',
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-3 sm:p-6"
      role="dialog"
      aria-modal="true"
      aria-labelledby="arch-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-6xl max-h-[92vh] flex flex-col overflow-hidden shadow-xl">
        {/* Modal Header */}
        <div className="px-5 sm:px-6 py-4 border-b border-slate-200 flex items-start justify-between gap-4 shrink-0">
          <div className="min-w-0">
            <h2
              id="arch-modal-title"
              className="font-display text-base sm:text-lg font-bold text-slate-900"
            >
              ZeroGate Architecture &amp; Zero Trust Data Flow
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Interactive blueprint of the Policy Enforcement Point, ZTNA Proxy Gateway, and SecOps telemetry pipeline
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close architecture modal"
            className="p-2 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-lg transition-colors shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        {/* Interactive Toolbar */}
        <div className="px-5 sm:px-6 py-3 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 shrink-0">
          {/* Lens Filter Tabs */}
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg" role="group" aria-label="Architecture view lens">
            {(
              [
                { id: 'full', label: 'Full ZTNA Flow' },
                { id: 'pep', label: 'PEP & Policy' },
                { id: 'secops', label: 'Proxy & SecOps' },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelectLens(item.id)}
                aria-pressed={lens === item.id}
                className={`px-2.5 sm:px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  lens === item.id
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          {/* Packet Scenario Selector */}
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg" role="group" aria-label="Simulate request scenario">
            {(
              [
                { id: 'allow', label: 'Allowed Request' },
                { id: 'step_up', label: 'Step-Up MFA' },
                { id: 'deny', label: 'Blocked & Revoked' },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelectScenario(item.id)}
                aria-pressed={scenario === item.id}
                className={`px-2.5 sm:px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  scenario === item.id
                    ? 'bg-slate-900 text-white shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          {/* Step Playback Controls */}
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => handleStepJump(activeStepIndex - 1)}
              disabled={activeStepIndex === 0}
              aria-label="Previous trace step"
              className="p-2 text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 disabled:opacity-40"
            >
              <ChevronLeft className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={() => setPlaying((p) => !p)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-teal-800 hover:bg-teal-900 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              {playing ? (
                <>
                  <Pause className="w-3.5 h-3.5" aria-hidden="true" />
                  Pause Trace
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  Play Flow
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => handleStepJump(activeStepIndex + 1)}
              disabled={activeStepIndex >= trace.steps.length - 1}
              aria-label="Next trace step"
              className="p-2 text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 disabled:opacity-40"
            >
              <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* Scrollable Modal Body */}
        <div className="flex-1 overflow-y-auto p-5 sm:p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left: Topology Canvas & Ordered Trace */}
          <div className="lg:col-span-8 space-y-5 min-w-0">
            {/* Active Scenario Summary Strip */}
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200 text-xs">
              <div className="min-w-0">
                <span className="font-semibold text-slate-900">{trace.label}</span>
                <span className="text-slate-400 mx-2" aria-hidden="true">·</span>
                <span className="text-slate-600">{trace.subtitle}</span>
              </div>
              <span
                className={`font-mono font-semibold whitespace-nowrap ${
                  trace.finalVerdict === 'ALLOW'
                    ? 'text-green-700'
                    : trace.finalVerdict === 'CHALLENGE'
                      ? 'text-amber-700'
                      : 'text-red-700'
                }`}
              >
                Outcome: {trace.finalVerdict}
              </span>
            </div>

            {/* Interactive 4x2 Plane Diagram with SVG Flow Connectors */}
            <div className="relative bg-slate-50 border border-slate-200 rounded-xl p-4 sm:p-5 overflow-x-auto">
              {/* Desktop SVG Connector Lines (aligned behind the 4x2 node grid) */}
              <svg
                viewBox="0 0 800 300"
                className="hidden md:block absolute inset-0 w-full h-full pointer-events-none"
                preserveAspectRatio="none"
                aria-hidden="true"
              >
                <defs>
                  <marker
                    id="zg-arrow"
                    markerWidth="6"
                    markerHeight="6"
                    refX="5"
                    refY="3"
                    orient="auto"
                  >
                    <path d="M 0 0 L 6 3 L 0 6 z" fill="#94a3b8" />
                  </marker>
                  <marker
                    id="zg-arrow-active"
                    markerWidth="6"
                    markerHeight="6"
                    refX="5"
                    refY="3"
                    orient="auto"
                  >
                    <path d="M 0 0 L 6 3 L 0 6 z" fill="#0f766e" />
                  </marker>
                </defs>

                {/* Row 1 horizontal control & telemetry flow */}
                <line x1="175" y1="88" x2="230" y2="88" stroke="#94a3b8" strokeWidth="1.5" markerEnd="url(#zg-arrow)" />
                <line x1="375" y1="88" x2="430" y2="88" stroke="#0f766e" strokeWidth="1.75" markerEnd="url(#zg-arrow-active)" />
                <line x1="575" y1="88" x2="628" y2="88" stroke="#94a3b8" strokeWidth="1.5" strokeDasharray="4 3" markerEnd="url(#zg-arrow)" />

                {/* Row 2 horizontal data & audit flow */}
                <line x1="175" y1="218" x2="230" y2="218" stroke="#94a3b8" strokeWidth="1.5" strokeDasharray="4 3" markerEnd="url(#zg-arrow)" />
                <line x1="375" y1="218" x2="430" y2="218" stroke="#0f766e" strokeWidth="1.75" markerEnd="url(#zg-arrow-active)" />
                <line x1="575" y1="218" x2="628" y2="218" stroke="#0f766e" strokeWidth="1.75" markerEnd="url(#zg-arrow-active)" />

                {/* Vertical cross-plane links */}
                <line x1="100" y1="128" x2="100" y2="178" stroke="#94a3b8" strokeWidth="1.5" markerEnd="url(#zg-arrow)" />
                <line x1="300" y1="128" x2="300" y2="178" stroke="#0f766e" strokeWidth="1.75" markerEnd="url(#zg-arrow-active)" />
                <line x1="500" y1="128" x2="500" y2="178" stroke="#0f766e" strokeWidth="1.75" markerEnd="url(#zg-arrow-active)" />
                <line x1="700" y1="128" x2="700" y2="178" stroke="#0f766e" strokeWidth="1.75" markerEnd="url(#zg-arrow-active)" />
              </svg>

              <div className="relative z-10 grid grid-cols-1 md:grid-cols-4 gap-4">
                {colNodes.map((col) => {
                  const nodesInCol = ARCHITECTURE_NODES.filter((n) => n.gridCol === col).sort(
                    (a, b) => a.gridRow - b.gridRow,
                  );
                  return (
                    <div key={col} className="space-y-3">
                      <p className="text-[11px] font-semibold text-slate-500 text-center">
                        {planeHeaders[col]}
                      </p>
                      {nodesInCol.map((node) => {
                        const Icon = NODE_ICONS[node.id];
                        const inLens = visibleNodeIds.has(node.id);
                        const isSelected = selectedNode.id === node.id;
                        const isCurrentStep = currentStep?.nodeId === node.id;
                        const nodeState = getNodeScenarioVerdict(node.id, scenario);

                        return (
                          <button
                            key={node.id}
                            type="button"
                            onClick={() => handleSelectNode(node.id)}
                            aria-pressed={isSelected}
                            className={`w-full text-left p-3 rounded-lg border transition-colors bg-white focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-700 ${
                              !inLens ? 'opacity-40' : ''
                            } ${
                              isCurrentStep
                                ? 'border-teal-700 ring-2 ring-teal-700/20'
                                : isSelected
                                  ? 'border-slate-900'
                                  : 'border-slate-200 hover:border-slate-400'
                            }`}
                          >
                            <div className="flex items-start justify-between gap-2">
                              <Icon
                                className={`w-4 h-4 shrink-0 mt-0.5 ${
                                  isCurrentStep ? 'text-teal-800' : 'text-slate-600'
                                }`}
                                aria-hidden="true"
                              />
                              <span
                                className={`text-[11px] font-mono font-semibold whitespace-nowrap ${verdictLabelStyle(
                                  nodeState.verdict,
                                )}`}
                              >
                                {nodeState.step ? `#${nodeState.step.stepNumber} ${nodeState.verdict}` : 'IDLE'}
                              </span>
                            </div>

                            <p className="text-xs font-semibold text-slate-900 mt-2 leading-snug">
                              {node.shortLabel}
                            </p>

                            <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px] text-slate-500">
                              <span className="truncate">{node.planeLabel}</span>
                              {node.implementation === 'SIMULATED' ? (
                                <span className="font-mono text-[10px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1 py-0.5 rounded shrink-0">
                                  SIMULATED
                                </span>
                              ) : (
                                <span className="font-mono text-[10px] text-slate-500 shrink-0">
                                  {node.implementation}
                                </span>
                              )}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Interactive Step-by-Step Packet Trace */}
            <div className="space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-display text-xs font-semibold text-slate-900">
                  Live Packet &amp; Policy Trace ({activeStepIndex + 1} of {trace.steps.length})
                </h3>
                <span className="text-xs text-slate-500">Click any step or node to inspect</span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {trace.steps.map((step, idx) => {
                  const active = idx === activeStepIndex;
                  return (
                    <button
                      key={`${scenario}-${step.stepNumber}`}
                      type="button"
                      onClick={() => handleStepJump(idx)}
                      className={`p-2.5 text-left rounded-lg border transition-colors ${
                        active
                          ? 'bg-slate-900 text-white border-slate-900'
                          : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1 text-[11px] font-mono">
                        <span>Step {step.stepNumber}</span>
                        <span
                          className={
                            active ? 'text-teal-300 font-semibold' : `${verdictLabelStyle(step.verdict)} font-semibold`
                          }
                        >
                          {step.verdict}
                        </span>
                      </div>
                      <p className="text-xs font-medium mt-1 truncate">{step.title}</p>
                    </button>
                  );
                })}
              </div>

              {currentStep && (
                <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-lg text-xs">
                  <div className="flex flex-wrap items-center gap-2 font-medium text-slate-900">
                    <span className="font-mono text-teal-800">Step {currentStep.stepNumber}</span>
                    <span aria-hidden="true">·</span>
                    <span>{currentStep.title}</span>
                    <span aria-hidden="true">·</span>
                    <span className={`font-mono ${verdictLabelStyle(currentStep.verdict)}`}>
                      {currentStep.verdict}
                    </span>
                  </div>
                  <p className="text-slate-600 mt-1 leading-relaxed">{currentStep.detail}</p>
                </div>
              )}
            </div>
          </div>

          {/* Right: Selected Component Inspector */}
          <aside className="lg:col-span-4 border border-slate-200 rounded-xl p-5 space-y-4 bg-white">
            <div className="border-b border-slate-200 pb-3 space-y-1">
              <div className="flex items-center justify-between gap-2 text-xs text-slate-500">
                <span>{selectedNode.planeLabel}</span>
                {selectedNode.implementation === 'SIMULATED' ? (
                  <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
                    SIMULATED
                  </span>
                ) : (
                  <span className="font-mono text-[11px] font-semibold text-teal-800">
                    {selectedNode.implementation}
                  </span>
                )}
              </div>
              <h3 className="font-display text-base font-bold text-slate-900">
                {selectedNode.title}
              </h3>
              <p className="text-xs font-mono text-slate-500">{selectedNode.moduleRef}</p>
            </div>

            <p className="text-xs text-slate-700 leading-relaxed">{selectedNode.summary}</p>

            {selectedNodeState.step && (
              <div className="pt-3 border-t border-slate-100 space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-900">
                    Scenario Behavior (Step {selectedNodeState.step.stepNumber})
                  </span>
                  <span className={`font-mono font-semibold ${verdictLabelStyle(selectedNodeState.verdict)}`}>
                    {selectedNodeState.verdict}
                  </span>
                </div>
                <p className="text-xs text-slate-600 leading-relaxed">
                  {selectedNodeState.step.detail}
                </p>
              </div>
            )}

            <div className="pt-3 border-t border-slate-100 space-y-2">
              <p className="text-xs font-semibold text-slate-900">Signals Evaluated</p>
              <ul className="space-y-1 text-xs text-slate-600 list-disc pl-4">
                {selectedNode.inputs.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>

            <div className="pt-3 border-t border-slate-100 space-y-2">
              <p className="text-xs font-semibold text-slate-900">Enforcement Outputs</p>
              <ul className="space-y-1 text-xs text-slate-600 list-disc pl-4">
                {selectedNode.outputs.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>

            <div className="pt-3 border-t border-slate-100 space-y-1">
              <p className="text-xs font-semibold text-slate-900">Production Replacement Stack</p>
              <p className="text-xs text-slate-600 leading-relaxed">
                {selectedNode.productionEquivalent}
              </p>
            </div>
          </aside>
        </div>
      </div>
    </div>
  );
}
