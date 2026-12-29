import { inspectUrlSafely, type ExtractedUrlInfo } from '../security/sanitizer.ts';
import { callMcpTool } from '../mcp/mcpClient.ts';
import type { ThreatIntelResult } from '../tools/threatIntel.ts';
import type { ScoringSignal } from '../scoring/riskEngine.ts';

export interface UrlAgentOutput {
  urlAnalysis: ExtractedUrlInfo[];
  reputationResults: ThreatIntelResult[];
  reputationStatuses: Array<'confirmed_malicious' | 'no_known_threat' | 'unknown' | 'unavailable'>;
  signals: ScoringSignal[];
  toolsCalled: string[];
  summary: string;
}

export async function runUrlIntelligenceAgent(urls: string[]): Promise<UrlAgentOutput> {
  const uniqueUrls = Array.from(new Set(urls)).slice(0, 5);
  const urlAnalysis: ExtractedUrlInfo[] = [];
  const reputationResults: ThreatIntelResult[] = [];
  const reputationStatuses: Array<'confirmed_malicious' | 'no_known_threat' | 'unknown' | 'unavailable'> = [];
  const signals: ScoringSignal[] = [];
  const toolsCalled: string[] = [];

  if (uniqueUrls.length === 0) {
    return {
      urlAnalysis,
      reputationResults,
      reputationStatuses,
      signals,
      toolsCalled,
      summary: 'No URLs were found in the submitted input.',
    };
  }

  for (let i = 0; i < uniqueUrls.length; i++) {
    const raw = uniqueUrls[i];
    const info = inspectUrlSafely(raw);
    if (!info) continue;
    urlAnalysis.push(info);

    if (info.warnings.length > 0) {
      signals.push({
        id: `url_struct_${i}`,
        category: 'url_structure',
        evidenceClass: 'suspicious_indicator',
        title: `Suspicious URL structure: ${info.hostname}`,
        detail: info.warnings.join(' '),
        rawPoints: Math.min(10, 3 + info.warnings.length * 3),
        confidence: info.warnings.length >= 2 ? 'high' : 'medium',
      });
    }

    // Call external reputation checks strictly via the official MCP client/server boundary.
    // Never opens, fetches, previews, or follows redirects on the target URL.
    const [gsbCall, vtCall] = await Promise.all([
      callMcpTool('check_url_reputation', { url: info.normalized }),
      callMcpTool('check_url_threat_intelligence', { url: info.normalized }),
    ]);

    if (!toolsCalled.includes('check_url_reputation')) toolsCalled.push('check_url_reputation');
    if (!toolsCalled.includes('check_url_threat_intelligence')) toolsCalled.push('check_url_threat_intelligence');

    const handleRep = (provider: 'google_safe_browsing' | 'virustotal', mcpRes: typeof gsbCall) => {
      if (mcpRes.status !== 'ok' || !mcpRes.data) {
        reputationStatuses.push('unavailable');
        signals.push({
          id: `url_rep_${provider}_${i}`,
          category: 'reputation',
          evidenceClass: 'unavailable',
          title: `${provider === 'google_safe_browsing' ? 'Google Safe Browsing' : 'VirusTotal'} check unavailable`,
          detail: mcpRes.error || 'External reputation tool call did not complete.',
          rawPoints: 0,
          confidence: 'low',
        });
        return;
      }

      const payload = mcpRes.data as { reputation?: ThreatIntelResult };
      const rep = payload.reputation;
      if (!rep) return;
      reputationResults.push(rep);

      if (rep.status === 'confirmed_malicious') {
        reputationStatuses.push('confirmed_malicious');
        signals.push({
          id: `url_rep_mal_${provider}_${i}`,
          category: 'reputation',
          evidenceClass: 'confirmed_malicious',
          title: `Confirmed malicious URL (${provider === 'google_safe_browsing' ? 'Safe Browsing' : 'VirusTotal'})`,
          detail: rep.evidence,
          rawPoints: 35,
          confidence: 'high',
        });
      } else if (rep.status === 'no_known_threat') {
        reputationStatuses.push('no_known_threat');
      } else if (rep.status === 'unconfigured' || rep.status === 'unavailable') {
        reputationStatuses.push('unavailable');
        signals.push({
          id: `url_rep_unavail_${provider}_${i}`,
          category: 'reputation',
          evidenceClass: 'unavailable',
          title: `${provider === 'google_safe_browsing' ? 'Google Safe Browsing' : 'VirusTotal'} unavailable`,
          detail: rep.evidence,
          rawPoints: 0,
          confidence: 'low',
        });
      } else {
        reputationStatuses.push('unknown');
      }
    };

    handleRep('google_safe_browsing', gsbCall);
    handleRep('virustotal', vtCall);
  }

  return {
    urlAnalysis,
    reputationResults,
    reputationStatuses,
    signals,
    toolsCalled,
    summary: `Inspected ${urlAnalysis.length} URL(s) strictly as text without visiting them; called ${toolsCalled.length} MCP reputation tool(s).`,
  };
}
