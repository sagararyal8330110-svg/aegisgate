"use client";

import React, { useEffect, useMemo } from "react";
import {
  ReactFlow,
  Background,
  Controls,
  MarkerType,
  Position,
  useNodesState,
  type Node,
  type Edge,
} from "@xyflow/react";

interface FirewallGraphProps {
  agentProfile: string;
  proposedTool: string;
  decision: "ALLOWED" | "REDACTED" | "BLOCKED" | null;
  stage1Ms: number | null;
  stage2Ms: number | null;
  running: boolean;
}

const INITIAL_POSITIONS: Record<string, { x: number; y: number }> = {
  ingress: { x: 10, y: 95 },
  stage1: { x: 275, y: 20 },
  stage2: { x: 275, y: 170 },
  egress: { x: 540, y: 95 },
};

export function FirewallGraph({
  agentProfile,
  proposedTool,
  decision,
  stage1Ms,
  stage2Ms,
  running,
}: FirewallGraphProps) {
  const buildNodes = (existingNodes?: Node[]): Node[] => {
    const isBlocked = decision === "BLOCKED";
    const isRedacted = decision === "REDACTED";
    const isAllowed = decision === "ALLOWED";

    const getPos = (id: string) =>
      existingNodes?.find((n) => n.id === id)?.position ?? INITIAL_POSITIONS[id];

    const baseCard: React.CSSProperties = {
      borderRadius: "10px",
      padding: "10px 14px",
      fontSize: "12px",
      fontFamily: "var(--font-mono), monospace",
      background: "#ffffff",
      color: "#09090b",
      border: "1px solid #d4d4d8",
      boxShadow: "0 1px 3px rgba(0,0,0,0.06)",
      width: 195,
      cursor: "grab",
    };

    return [
      {
        id: "ingress",
        position: getPos("ingress"),
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div>
              <div className="text-[10px] uppercase tracking-wider text-zinc-500">01 • Ingress</div>
              <div className="font-semibold text-zinc-900 truncate mt-0.5">{agentProfile}</div>
            </div>
          ),
        },
        style: baseCard,
      },
      {
        id: "stage1",
        position: getPos("stage1"),
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div>
              <div className="flex items-center justify-between text-[10px] text-zinc-500">
                <span>02 • AST / PII</span>
                <span className="font-semibold text-zinc-900">
                  {running ? "..." : stage1Ms !== null ? `${stage1Ms}ms` : "IDLE"}
                </span>
              </div>
              <div className="font-semibold text-zinc-900 mt-0.5">Deterministic Guard</div>
            </div>
          ),
        },
        style: {
          ...baseCard,
          borderColor: isRedacted ? "#d97706" : decision ? "#18181b" : "#d4d4d8",
        },
      },
      {
        id: "stage2",
        position: getPos("stage2"),
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div>
              <div className="flex items-center justify-between text-[10px] text-zinc-500">
                <span>03 • OWASP ASI</span>
                <span className="font-semibold text-zinc-900">
                  {running ? "..." : stage2Ms !== null ? `${stage2Ms}ms` : "IDLE"}
                </span>
              </div>
              <div className="font-semibold text-zinc-900 mt-0.5">Semantic Classifier</div>
            </div>
          ),
        },
        style: {
          ...baseCard,
          borderColor: isBlocked ? "#dc2626" : decision ? "#18181b" : "#d4d4d8",
        },
      },
      {
        id: "egress",
        position: getPos("egress"),
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div>
              <div className="flex items-center justify-between text-[10px]">
                <span className="text-zinc-500">04 • Tool Sink</span>
                <span
                  className={`font-bold ${
                    isBlocked
                      ? "text-red-600"
                      : isRedacted
                      ? "text-amber-600"
                      : isAllowed
                      ? "text-emerald-600"
                      : "text-zinc-400"
                  }`}
                >
                  {isBlocked ? "SEVERED" : isAllowed || isRedacted ? "APPROVED" : "GATED"}
                </span>
              </div>
              <div className="font-semibold text-zinc-900 truncate mt-0.5">{proposedTool}()</div>
            </div>
          ),
        },
        style: {
          ...baseCard,
          background: isBlocked ? "#fef2f2" : isAllowed || isRedacted ? "#f0fdf4" : "#ffffff",
          borderColor: isBlocked ? "#dc2626" : isAllowed || isRedacted ? "#16a34a" : "#d4d4d8",
        },
      },
    ];
  };

  const [nodes, setNodes, onNodesChange] = useNodesState(buildNodes());

  useEffect(() => {
    setNodes((prev) => buildNodes(prev));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agentProfile, proposedTool, decision, stage1Ms, stage2Ms, running]);

  const edges: Edge[] = useMemo(() => {
    const isBlocked = decision === "BLOCKED";
    const activeColor = isBlocked ? "#dc2626" : decision ? "#16a34a" : "#71717a";

    return [
      {
        id: "e-in-1",
        source: "ingress",
        target: "stage1",
        type: "smoothstep",
        animated: running || Boolean(decision),
        style: { stroke: "#3f3f46", strokeWidth: 1.75 },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#3f3f46" },
      },
      {
        id: "e-in-2",
        source: "ingress",
        target: "stage2",
        type: "smoothstep",
        animated: running || Boolean(decision),
        style: { stroke: "#3f3f46", strokeWidth: 1.75 },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#3f3f46" },
      },
      {
        id: "e-1-out",
        source: "stage1",
        target: "egress",
        type: "smoothstep",
        animated: Boolean(decision) && !isBlocked,
        style: {
          stroke: activeColor,
          strokeWidth: 1.75,
          strokeDasharray: isBlocked ? "5,5" : undefined,
        },
        markerEnd: { type: MarkerType.ArrowClosed, color: activeColor },
      },
      {
        id: "e-2-out",
        source: "stage2",
        target: "egress",
        type: "smoothstep",
        animated: Boolean(decision) && !isBlocked,
        style: {
          stroke: activeColor,
          strokeWidth: 1.75,
          strokeDasharray: isBlocked ? "5,5" : undefined,
        },
        markerEnd: { type: MarkerType.ArrowClosed, color: activeColor },
      },
    ];
  }, [decision, running]);

  return (
    <div className="h-[270px] w-full rounded-lg border border-zinc-200 bg-[#fafafa] overflow-hidden">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        nodesDraggable={true}
        style={{ backgroundColor: "#fafafa" }}
        fitView
        proOptions={{ hideAttribution: true }}
      >
        <Background color="#d4d4d8" gap={18} size={1} />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}