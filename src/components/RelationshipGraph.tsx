import { useMemo, useState } from 'react';
import { Globe, Server, Network, Shield, Cpu, Database, Building2 } from 'lucide-react';
import type { GraphNode, GraphNodeType, RelationshipGraph as GraphData } from '../types';

const NODE_STYLE: Record<
  GraphNodeType,
  { fill: string; stroke: string; text: string; tag: string }
> = {
  submitted_domain: { fill: '#222923', stroke: '#71977A', text: '#E8EEE8', tag: 'SUBMITTED' },
  root_domain: { fill: '#1A241D', stroke: '#52785C', text: '#E8EEE8', tag: 'ROOT DOMAIN' },
  subdomain: { fill: '#171B18', stroke: '#3F6F53', text: '#A0AAA1', tag: 'SUBDOMAIN' },
  ipv4: { fill: '#1E2520', stroke: '#52785C', text: '#E8EEE8', tag: 'IPv4' },
  ipv6: { fill: '#1E2520', stroke: '#52785C', text: '#E8EEE8', tag: 'IPv6' },
  dns_record: { fill: '#171B18', stroke: '#303A32', text: '#A0AAA1', tag: 'DNS' },
  hosting_provider: { fill: '#1B221D', stroke: '#315C43', text: '#E8EEE8', tag: 'HOSTING' },
  isp: { fill: '#171B18', stroke: '#303A32', text: '#A0AAA1', tag: 'ISP' },
  asn: { fill: '#1B221D', stroke: '#52785C', text: '#E8EEE8', tag: 'ASN' },
};

const COLUMN_ORDER: Record<GraphNodeType, number> = {
  root_domain: 0,
  subdomain: 0,
  submitted_domain: 1,
  dns_record: 2,
  ipv4: 2,
  ipv6: 2,
  hosting_provider: 3,
  isp: 3,
  asn: 3,
};

function getNodeIcon(type: GraphNodeType) {
  switch (type) {
    case 'submitted_domain':
    case 'root_domain':
    case 'subdomain':
      return <Globe size={14} />;
    case 'ipv4':
    case 'ipv6':
      return <Server size={14} />;
    case 'dns_record':
      return <Database size={14} />;
    case 'hosting_provider':
      return <Building2 size={14} />;
    case 'isp':
      return <Network size={14} />;
    case 'asn':
      return <Cpu size={14} />;
    default:
      return <Shield size={14} />;
  }
}

function truncateLabel(label: string, max = 24) {
  return label.length > max ? `${label.slice(0, max - 1)}…` : label;
}

export function RelationshipGraph({
  graph,
  title = 'Domain–IP Relationship Explorer',
  compact = false,
}: {
  graph: GraphData;
  title?: string;
  compact?: boolean;
}) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const layout = useMemo(() => {
    const columns: GraphNode[][] = [[], [], [], []];
    for (const node of graph.nodes) {
      const col = COLUMN_ORDER[node.type] ?? 2;
      columns[col].push(node);
    }

    const activeCols = columns.map((c, idx) => ({ idx, nodes: c })).filter((c) => c.nodes.length > 0);
    const colCount = Math.max(activeCols.length, 1);
    const width = compact ? 760 : 940;
    const nodeWidth = 176;
    const nodeHeight = 52;
    const maxRows = Math.max(...activeCols.map((c) => c.nodes.length), 1);
    const rowGap = 72;
    const height = Math.max(compact ? 270 : 340, maxRows * rowGap + 70);

    const positions = new Map<string, { x: number; y: number }>();
    activeCols.forEach((col, cIdx) => {
      const x =
        colCount === 1
          ? width / 2 - nodeWidth / 2
          : 36 + (cIdx * (width - nodeWidth - 72)) / (colCount - 1);
      const totalColHeight = col.nodes.length * rowGap - (rowGap - nodeHeight);
      const startY = (height - totalColHeight) / 2;
      col.nodes.forEach((n, rIdx) => {
        positions.set(n.id, { x, y: startY + rIdx * rowGap });
      });
    });

    return { width, height, nodeWidth, nodeHeight, positions };
  }, [graph.nodes, compact]);

  const selectedNode = useMemo(
    () => graph.nodes.find((n) => n.id === selectedNodeId) || graph.nodes[0] || null,
    [graph.nodes, selectedNodeId]
  );

  if (!graph.nodes.length) {
    return (
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <Network size={16} color="var(--green-muted)" />
            {title}
          </h3>
        </div>
        <p className="card-subtitle">
          No DNS or IP relationship nodes available yet. Run a URL scan to inspect infrastructure relationships.
        </p>
      </div>
    );
  }

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h3 className="card-title">
            <Network size={16} color="var(--green-muted)" />
            {title}
          </h3>
          <p className="card-subtitle">
            Relationships shown strictly reflect observed DNS records and IP intelligence. Select any node to inspect.
          </p>
        </div>
        <span className="badge">{graph.nodes.length} nodes · {graph.edges.length} links</span>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: compact ? '1fr' : 'minmax(0, 1fr) 270px', gap: 16 }}>
        <div
          style={{
            background: 'var(--bg-main)',
            border: '1px solid var(--border-color)',
            borderRadius: 'var(--radius-sm)',
            overflowX: 'auto',
          }}
        >
          <svg
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            style={{ width: '100%', minWidth: 640, height: 'auto', display: 'block' }}
          >
            <defs>
              <marker
                id="pg-arrow"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#52785C" />
              </marker>
            </defs>

            {graph.edges.map((edge) => {
              const src = layout.positions.get(edge.source);
              const dst = layout.positions.get(edge.target);
              if (!src || !dst) return null;
              const x1 = src.x + layout.nodeWidth;
              const y1 = src.y + layout.nodeHeight / 2;
              const x2 = dst.x;
              const y2 = dst.y + layout.nodeHeight / 2;
              const mx = (x1 + x2) / 2;
              const isHighlighted =
                selectedNode && (edge.source === selectedNode.id || edge.target === selectedNode.id);

              return (
                <g key={edge.id}>
                  <path
                    d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                    fill="none"
                    stroke={isHighlighted ? '#71977A' : '#303A32'}
                    strokeWidth={isHighlighted ? 2 : 1.3}
                    markerEnd="url(#pg-arrow)"
                  />
                  <rect
                    x={mx - 34}
                    y={(y1 + y2) / 2 - 9}
                    width={68}
                    height={16}
                    rx={4}
                    fill="#141815"
                    stroke="#303A32"
                    strokeWidth={0.8}
                  />
                  <text
                    x={mx}
                    y={(y1 + y2) / 2 + 2.5}
                    textAnchor="middle"
                    fontSize={9.5}
                    fill="#A0AAA1"
                    fontFamily="Inter, sans-serif"
                  >
                    {edge.label}
                  </text>
                </g>
              );
            })}

            {graph.nodes.map((node) => {
              const pos = layout.positions.get(node.id);
              if (!pos) return null;
              const style = NODE_STYLE[node.type] || NODE_STYLE.dns_record;
              const isSelected = selectedNode?.id === node.id;

              return (
                <g
                  key={node.id}
                  onClick={() => setSelectedNodeId(node.id)}
                  style={{ cursor: 'pointer' }}
                >
                  <rect
                    x={pos.x}
                    y={pos.y}
                    width={layout.nodeWidth}
                    height={layout.nodeHeight}
                    rx={7}
                    fill={style.fill}
                    stroke={isSelected ? '#71977A' : style.stroke}
                    strokeWidth={isSelected ? 2 : 1.2}
                  />
                  <text
                    x={pos.x + 11}
                    y={pos.y + 18}
                    fontSize={9.5}
                    fontWeight={600}
                    letterSpacing={0.5}
                    fill="#71977A"
                    fontFamily="Inter, sans-serif"
                  >
                    {style.tag}
                  </text>
                  <text
                    x={pos.x + 11}
                    y={pos.y + 36}
                    fontSize={11.5}
                    fontWeight={500}
                    fill={style.text}
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {truncateLabel(node.label, 22)}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {selectedNode && (
          <div className="card-elevated" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--green-muted)' }}>
              {getNodeIcon(selectedNode.type)}
              <span style={{ fontSize: 11.5, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                {NODE_STYLE[selectedNode.type]?.tag || selectedNode.type}
              </span>
            </div>
            <div className="mono" style={{ fontSize: 13, fontWeight: 600, wordBreak: 'break-all' }}>
              {selectedNode.label}
            </div>
            <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: 10, display: 'flex', flexDirection: 'column', gap: 7 }}>
              {Object.entries(selectedNode.meta || {}).map(([k, v]) =>
                v !== null && v !== undefined && v !== '' ? (
                  <div key={k} style={{ display: 'flex', justifyContent: 'space-between', gap: 8, fontSize: 12 }}>
                    <span style={{ color: 'var(--text-secondary)', textTransform: 'capitalize' }}>
                      {k.replace(/([A-Z])/g, ' $1')}
                    </span>
                    <span className="mono" style={{ color: 'var(--text-primary)', textAlign: 'right' }}>
                      {String(v)}
                    </span>
                  </div>
                ) : null
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
