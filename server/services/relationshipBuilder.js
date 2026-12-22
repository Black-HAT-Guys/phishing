/**
 * Builds a Domain-IP Relationship Graph strictly from observed DNS and IP intelligence data.
 * Never invents connections or nodes that are not backed by actual records.
 */
export function buildRelationshipGraph({ submittedDomain, dnsResult, ipIntel }) {
  const nodes = [];
  const edges = [];
  const nodeIds = new Set();

  function addNode(node) {
    if (nodeIds.has(node.id)) return;
    nodeIds.add(node.id);
    nodes.push(node);
  }

  function addEdge(source, target, label, relationType) {
    const id = `${source}__${relationType}__${target}`;
    if (edges.some((e) => e.id === id)) return;
    edges.push({ id, source, target, label, relationType });
  }

  const submittedId = `domain:${submittedDomain}`;
  addNode({
    id: submittedId,
    type: 'submitted_domain',
    label: submittedDomain,
    meta: {
      role: 'Submitted Domain',
      protocol: dnsResult.isIpAddress ? 'IP Literal' : 'Domain',
      lookupStatus: dnsResult.lookupStatus,
    },
  });

  // Root domain (only if different from submitted domain)
  if (dnsResult.rootDomain && dnsResult.rootDomain !== submittedDomain) {
    const rootId = `root:${dnsResult.rootDomain}`;
    addNode({
      id: rootId,
      type: 'root_domain',
      label: dnsResult.rootDomain,
      meta: { role: 'Root Domain', tld: dnsResult.tld },
    });
    addEdge(submittedId, rootId, 'subdomain of', 'belongs_to');
  }

  // Subdomain labels (if any)
  if (dnsResult.subLabels && dnsResult.subLabels.length > 0 && dnsResult.rootDomain) {
    const subId = `sub:${submittedDomain}`;
    // Only add distinct subdomain node if we want to highlight the subdomain prefix
    const prefix = dnsResult.subLabels.join('.');
    addNode({
      id: subId,
      type: 'subdomain',
      label: `${prefix}.${dnsResult.rootDomain}`,
      meta: { role: 'Subdomain', prefix, depth: dnsResult.subLabels.length },
    });
    if (subId !== submittedId) {
      addEdge(submittedId, subId, 'subdomain', 'has_subdomain');
    }
  }

  // IPv4 A records
  for (const ip of dnsResult.aRecords || []) {
    const ipId = `ipv4:${ip}`;
    const intel = ipIntel.find((i) => i.ip === ip);
    addNode({
      id: ipId,
      type: 'ipv4',
      label: ip,
      meta: {
        role: 'Resolved IPv4 Address',
        version: 'IPv4',
        country: intel?.country || null,
        city: intel?.city || null,
        asn: intel?.asn || null,
        isp: intel?.isp || null,
        hostingProvider: intel?.hostingProvider || null,
        dataAvailable: intel?.dataAvailable ?? false,
      },
    });
    addEdge(submittedId, ipId, 'A record', 'resolves_to_a');
    attachIpIntelNodes(ipId, intel, addNode, addEdge);
  }

  // IPv6 AAAA records
  for (const ip of dnsResult.aaaaRecords || []) {
    const ipId = `ipv6:${ip}`;
    const intel = ipIntel.find((i) => i.ip === ip);
    addNode({
      id: ipId,
      type: 'ipv6',
      label: ip,
      meta: {
        role: 'Resolved IPv6 Address',
        version: 'IPv6',
        country: intel?.country || null,
        city: intel?.city || null,
        asn: intel?.asn || null,
        isp: intel?.isp || null,
        hostingProvider: intel?.hostingProvider || null,
        dataAvailable: intel?.dataAvailable ?? false,
      },
    });
    addEdge(submittedId, ipId, 'AAAA record', 'resolves_to_aaaa');
    attachIpIntelNodes(ipId, intel, addNode, addEdge);
  }

  // DNS MX, NS, CNAME records (cap at 3 each to keep graph readable)
  for (const mx of (dnsResult.mxRecords || []).slice(0, 3)) {
    const id = `dns:mx:${mx}`;
    addNode({ id, type: 'dns_record', label: mx, meta: { role: 'DNS MX Record', recordType: 'MX' } });
    addEdge(submittedId, id, 'MX', 'has_mx');
  }

  for (const ns of (dnsResult.nsRecords || []).slice(0, 3)) {
    const id = `dns:ns:${ns}`;
    addNode({ id, type: 'dns_record', label: ns, meta: { role: 'DNS NS Record', recordType: 'NS' } });
    addEdge(submittedId, id, 'NS', 'has_ns');
  }

  for (const cname of (dnsResult.cnameRecords || []).slice(0, 2)) {
    const id = `dns:cname:${cname}`;
    addNode({ id, type: 'dns_record', label: cname, meta: { role: 'DNS CNAME Record', recordType: 'CNAME' } });
    addEdge(submittedId, id, 'CNAME', 'has_cname');
  }

  return { nodes, edges };
}

function attachIpIntelNodes(ipId, intel, addNode, addEdge) {
  if (!intel || !intel.dataAvailable) return;

  if (intel.hostingProvider) {
    const hostId = `host:${intel.hostingProvider}`;
    addNode({
      id: hostId,
      type: 'hosting_provider',
      label: intel.hostingProvider,
      meta: { role: 'Hosting Provider', source: intel.source },
    });
    addEdge(ipId, hostId, 'hosted by', 'hosted_by');
  }

  if (intel.isp && intel.isp !== intel.hostingProvider) {
    const ispId = `isp:${intel.isp}`;
    addNode({
      id: ispId,
      type: 'isp',
      label: intel.isp,
      meta: { role: 'ISP', source: intel.source },
    });
    addEdge(ipId, ispId, 'ISP', 'routed_by_isp');
  }

  if (intel.asn) {
    const asnId = `asn:${intel.asn}`;
    addNode({
      id: asnId,
      type: 'asn',
      label: intel.asn,
      meta: { role: 'Autonomous System', org: intel.asnOrg, source: intel.source },
    });
    addEdge(ipId, asnId, 'ASN', 'announced_by_asn');
  }
}
