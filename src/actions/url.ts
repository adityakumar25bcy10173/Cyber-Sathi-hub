"use server"

import { isIP } from "node:net";

const SUSPICIOUS_TLDS = [".xyz", ".top", ".club", ".work", ".click", ".loan", ".fit", ".gq", ".cf", ".tk", ".ml", ".cc", ".buzz"];
const SUSPICIOUS_KEYWORDS = [
  "login", "verify", "update", "banking", "secure", "account", "recover",
  "signin", "paypal", "apple", "google", "wallet", "crypto", "bonus", "free", "kyc",
  "support", "claim", "service", "validation", "authenticate", "password", "webscr"
];

export interface UrlAnalysisResponse {
  status: "success" | "error";
  threat_assessment?: Record<string, unknown>;
  report?: Record<string, unknown>;
  data?: Record<string, unknown>;
  error?: string;
}

export async function analyzeUrl(targetUrl: string): Promise<UrlAnalysisResponse> {
  const rawUrl = (targetUrl || "").trim();
  if (!rawUrl) {
    return { status: "error", error: "No URL provided." };
  }

  let parsed: URL;
  try {
    const normalizedUrl = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    parsed = new URL(normalizedUrl);
  } catch {
    return { status: "error", error: "Invalid URL format provided." };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { status: "error", error: "Only HTTP and HTTPS URLs can be analyzed." };
  }
  if (!parsed.hostname || !parsed.hostname.includes(".")) {
    return { status: "error", error: "Please provide a fully qualified domain or IP address." };
  }

  const hostname = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname || "";
  const search = parsed.search || "";
  const flags: string[] = [];
  let riskScore = 0;

  const ipVersion = isIP(hostname);
  const isIp = ipVersion !== 0;
  if (isIp) {
    flags.push("Direct IP address used instead of a domain name");
    riskScore += 40;
  }

  const matchedTld = SUSPICIOUS_TLDS.filter((tld) => hostname.endsWith(tld));
  if (matchedTld.length > 0) {
    flags.push(`Domain uses a TLD associated with elevated abuse (${matchedTld[0]})`);
    riskScore += 25;
  }

  const subdomainCount = isIp ? 0 : Math.max(0, hostname.split(".").length - 2);
  if (subdomainCount > 2) {
    flags.push(`Excessive subdomain nesting detected (${subdomainCount} subdomains)`);
    riskScore += 20;
  }

  const lowerFull = `${hostname}${pathname}${search}`.toLowerCase();
  const foundKeywords = SUSPICIOUS_KEYWORDS.filter((keyword) => lowerFull.includes(keyword));
  if (foundKeywords.length > 0) {
    flags.push(`Potentially deceptive keywords detected: ${foundKeywords.join(", ")}`);
    riskScore += 30;
  }

  if (rawUrl.length > 90) {
    flags.push(`Unusually long URL (${rawUrl.length} characters)`);
    riskScore += 15;
  }

  if (parsed.username || parsed.password) {
    flags.push("URL contains embedded user information before the hostname");
    riskScore += 35;
  }

  const isHttps = parsed.protocol === "https:";
  if (!isHttps) {
    flags.push("URL does not use HTTPS transport");
    riskScore += 10;
  }

  const threatScore = Math.min(100, riskScore);
  const severity = threatScore >= 50 ? "HIGH" : threatScore >= 25 ? "MEDIUM" : "LOW";
  const verdict = severity === "HIGH"
    ? "HIGH RISK — REVIEW CAREFULLY"
    : severity === "MEDIUM"
      ? "SUSPICIOUS HEURISTICS DETECTED"
      : "NO HIGH-RISK HEURISTICS DETECTED";

  const assessment = {
    url: rawUrl,
    domain: hostname,
    protocol: isHttps ? "HTTPS" : "HTTP",
    severity,
    threat_score: threatScore,
    verdict,
    anomalies_detected: flags.length > 0 ? flags : ["No configured suspicious heuristics were detected."],
    analysis_type: "rule-based heuristic analysis",
    heuristic_signals: {
      ip_host: isIp,
      ip_version: ipVersion || null,
      high_risk_tld: matchedTld.length > 0,
      credential_target_terms: foundKeywords,
      embedded_url_credentials: Boolean(parsed.username || parsed.password),
      url_length: rawUrl.length,
      // Kept for compatibility with the existing UI; this is not an ML confidence score.
      ml_analysis: "Rule-based heuristic analysis only — no ML confidence is calculated.",
    },
    disclaimer:
      "Heuristic results are indicative only. A low score does not prove a URL is safe; verify links independently.",
  };

  return {
    status: "success",
    threat_assessment: assessment,
    report: assessment,
    data: assessment,
  };
}
