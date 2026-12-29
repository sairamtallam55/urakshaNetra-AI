export interface ThreatIntelResult {
  provider: 'google_safe_browsing' | 'virustotal';
  url: string;
  status: 'confirmed_malicious' | 'no_known_threat' | 'unknown' | 'unavailable' | 'unconfigured';
  evidence: string;
  checkedAt: string;
  stats?: {
    malicious?: number;
    suspicious?: number;
    harmless?: number;
    undetected?: number;
    threatTypes?: string[];
  };
}

export function isSafeBrowsingConfigured(): boolean {
  const k = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  return Boolean(k && k.length > 8);
}

export function isVirusTotalConfigured(): boolean {
  const k = process.env.VIRUSTOTAL_API_KEY?.trim();
  return Boolean(k && k.length > 8);
}

export async function checkGoogleSafeBrowsing(url: string): Promise<ThreatIntelResult> {
  const checkedAt = new Date().toISOString();
  if (!isSafeBrowsingConfigured()) {
    return {
      provider: 'google_safe_browsing',
      url,
      status: 'unconfigured',
      evidence: 'GOOGLE_SAFE_BROWSING_API_KEY is not configured. Add it in server secrets to enable live Safe Browsing lookups.',
      checkedAt,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(process.env.GOOGLE_SAFE_BROWSING_API_KEY!.trim())}`;
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: controller.signal,
      body: JSON.stringify({
        client: { clientId: 'surakshanetra-ai', clientVersion: '1.0.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url }],
        },
      }),
    });

    if (!res.ok) {
      return {
        provider: 'google_safe_browsing',
        url,
        status: 'unavailable',
        evidence: `Google Safe Browsing API returned HTTP ${res.status}. Reputation status remains unknown.`,
        checkedAt,
      };
    }

    const data = (await res.json()) as { matches?: Array<{ threatType?: string }> };
    if (Array.isArray(data.matches) && data.matches.length > 0) {
      const threatTypes = Array.from(new Set(data.matches.map((m) => m.threatType || 'UNKNOWN')));
      return {
        provider: 'google_safe_browsing',
        url,
        status: 'confirmed_malicious',
        evidence: `Flagged by Google Safe Browsing for: ${threatTypes.join(', ')}.`,
        checkedAt,
        stats: { threatTypes, malicious: data.matches.length },
      };
    }

    return {
      provider: 'google_safe_browsing',
      url,
      status: 'no_known_threat',
      evidence: 'No match found in Google Safe Browsing threat lists at check time. This does not guarantee the link is safe.',
      checkedAt,
      stats: { threatTypes: [], malicious: 0 },
    };
  } catch (err) {
    return {
      provider: 'google_safe_browsing',
      url,
      status: 'unavailable',
      evidence: `Google Safe Browsing lookup failed: ${err instanceof Error ? err.message : 'network error'}.`,
      checkedAt,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function checkVirusTotalUrl(url: string): Promise<ThreatIntelResult> {
  const checkedAt = new Date().toISOString();
  if (!isVirusTotalConfigured()) {
    return {
      provider: 'virustotal',
      url,
      status: 'unconfigured',
      evidence: 'VIRUSTOTAL_API_KEY is not configured. Add it in server secrets to enable extended VirusTotal URL intelligence.',
      checkedAt,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 9000);
  try {
    // VirusTotal URL ID is base64url without padding. Never fetches the target URL itself.
    const urlId = Buffer.from(url, 'utf-8').toString('base64url').replace(/=+$/, '');
    const res = await fetch(`https://www.virustotal.com/api/v3/urls/${encodeURIComponent(urlId)}`, {
      method: 'GET',
      headers: {
        'x-apikey': process.env.VIRUSTOTAL_API_KEY!.trim(),
        Accept: 'application/json',
      },
      signal: controller.signal,
    });

    if (res.status === 404) {
      return {
        provider: 'virustotal',
        url,
        status: 'unknown',
        evidence: 'URL has no prior report in VirusTotal. Unknown status does not mean the URL is safe.',
        checkedAt,
      };
    }

    if (!res.ok) {
      return {
        provider: 'virustotal',
        url,
        status: 'unavailable',
        evidence: `VirusTotal API returned HTTP ${res.status}. Reputation status remains unknown.`,
        checkedAt,
      };
    }

    const payload = (await res.json()) as {
      data?: {
        attributes?: {
          last_analysis_stats?: {
            malicious?: number;
            suspicious?: number;
            harmless?: number;
            undetected?: number;
          };
        };
      };
    };

    const stats = payload.data?.attributes?.last_analysis_stats ?? {};
    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;

    if (malicious > 0) {
      return {
        provider: 'virustotal',
        url,
        status: 'confirmed_malicious',
        evidence: `VirusTotal reports ${malicious} malicious and ${suspicious} suspicious vendor detections.`,
        checkedAt,
        stats,
      };
    }

    if (suspicious > 0) {
      return {
        provider: 'virustotal',
        url,
        status: 'unknown',
        evidence: `VirusTotal reports ${suspicious} suspicious vendor detections with 0 confirmed malicious verdicts.`,
        checkedAt,
        stats,
      };
    }

    return {
      provider: 'virustotal',
      url,
      status: 'no_known_threat',
      evidence: `VirusTotal reports 0 malicious detections (${stats.harmless ?? 0} harmless, ${stats.undetected ?? 0} undetected).`,
      checkedAt,
      stats,
    };
  } catch (err) {
    return {
      provider: 'virustotal',
      url,
      status: 'unavailable',
      evidence: `VirusTotal lookup failed: ${err instanceof Error ? err.message : 'network error'}.`,
      checkedAt,
    };
  } finally {
    clearTimeout(timer);
  }
}
