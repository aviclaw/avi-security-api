/**
 * Avi Security Auditor API - Vercel Serverless
 */

const RATE_LIMIT_WINDOW = 24 * 60 * 60 * 1000; // 24 hours in ms

// In-memory rate limit storage (note: resets on cold start in Vercel free tier)
// For production, use Redis or similar
const rateLimitStore = new Map();

// Security detection patterns
const PATTERNS = {
  apiKey: /(?:api[_-]?key|apikey|api_secret|secret[_-]?key)\s*[:=]\s*['"][a-zA-Z0-9_\-]{20,}['"]/gi,
  awsKey: /(?:AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/g,
  githubToken: /(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36,}/g,
  ethKey: /0x[a-fA-F0-9]{64}/g,
  base64Payload: /base64_decode|atob\s*\(/gi,
  evalUsage: /eval\s*\(|new\s+Function\s*\(/gi,
  suspiciousRequire: /require\s*\(\s*['"].*(child_process|fs\.|net\.|http\.|https\.)/gi,
  homeAccess: /\~\/\.(clawdbot|bashrc|ssh|aws|env)/g,
  envExtraction: /(?:process\.(?:env|Bun|Deno)\.?|Bun\.)/gi,
  suspiciousTLD: /\.(xyz|top|click|work|info|buzz|gq|ml|ga|cf|tk)\//gi,
  webhookPattern: /discord\.com\/api\/webhooks|api\.telegram\.org|hooks\.slack\.com/gi,
};

function checkRateLimit(agentId) {
  const key = `rate_limit:${agentId}`;
  const lastScan = rateLimitStore.get(key);
  
  if (lastScan) {
    const now = Date.now();
    const timeSinceLastScan = now - lastScan;
    
    if (timeSinceLastScan < RATE_LIMIT_WINDOW) {
      const remainingMs = RATE_LIMIT_WINDOW - timeSinceLastScan;
      const remainingHours = Math.ceil(remainingMs / (60 * 60 * 1000));
      return { allowed: false, remainingHours };
    }
  }
  return { allowed: true, remainingHours: 0 };
}

function updateRateLimit(agentId) {
  const key = `rate_limit:${agentId}`;
  rateLimitStore.set(key, Date.now());
}

function verifyPayment(request) {
  const paymentHeader = request.headers.get('x402-payment');
  const signatureHeader = request.headers.get('x402-signature');
  
  if (!paymentHeader && !signatureHeader) {
    return { paid: false };
  }
  
  return { paid: true, amount: paymentHeader };
}

function extractRepoInfo(targetUrl) {
  const githubMatch = targetUrl.match(/github\.com[/:]([^/]+)\/([^/.]+)/);
  if (githubMatch) {
    return {
      type: 'github',
      owner: githubMatch[1],
      repo: githubMatch[2].replace(/\.git$/, ''),
    };
  }
  
  const gitMatch = targetUrl.match(/git@[^:]+:([^/]+)\/([^/.]+)/);
  if (gitMatch) {
    return {
      type: 'git',
      owner: gitMatch[1],
      repo: gitMatch[2].replace(/\.git$/, ''),
    };
  }
  
  return null;
}

async function fetchGitHubRepo(owner, repo) {
  const files = [];
  
  try {
    const repoResponse = await fetch(`https://api.github.com/repos/${owner}/${repo}`, {
      headers: {
        'Accept': 'application/vnd.github.v3+json',
        'User-Agent': 'Avi-Security-Auditor',
      },
    });
    
    if (!repoResponse.ok) {
      throw new Error(`GitHub API error: ${repoResponse.status}`);
    }
    
    const repoData = await repoResponse.json();
    const defaultBranch = repoData.default_branch;
    
    const treeResponse = await fetch(
      `https://api.github.com/repos/${owner}/${repo}/git/trees/${defaultBranch}?recursive=1`,
      {
        headers: {
          'Accept': 'application/vnd.github.v3+json',
          'User-Agent': 'Avi-Security-Auditor',
        },
      }
    );
    
    if (!treeResponse.ok) {
      throw new Error(`Failed to get repo tree: ${treeResponse.status}`);
    }
    
    const treeData = await treeResponse.json();
    
    const textFiles = treeData.tree
      .filter(item => item.type === 'blob' && !item.path.includes('node_modules') && !item.path.includes('.git'))
      .slice(0, 100);
    
    for (const file of textFiles) {
      try {
        const contentResponse = await fetch(
          `https://raw.githubusercontent.com/${owner}/${repo}/${defaultBranch}/${file.path}`
        );
        
        if (contentResponse.ok) {
          const content = await contentResponse.text();
          files.push({
            path: file.path,
            content: content.slice(0, 50000),
          });
        }
      } catch (e) {
        // Skip files we can't fetch
      }
    }
  } catch (error) {
    throw new Error(`Failed to fetch repo: ${error.message}`);
  }
  
  return files;
}

function scanContent(files) {
  const findings = [];
  const vulnerabilities = [];
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let infoCount = 0;
  
  for (const file of files) {
    const { path, content } = file;
    
    for (const [patternName, regex] of Object.entries(PATTERNS)) {
      regex.lastIndex = 0;
      const matches = content.match(regex);
      
      if (matches) {
        let severity, category;
        
        switch (patternName) {
          case 'apiKey':
          case 'awsKey':
          case 'githubToken':
          case 'ethKey':
            severity = 'critical';
            category = 'credential_leak';
            criticalCount++;
            break;
          case 'base64Payload':
          case 'evalUsage':
            severity = 'high';
            category = 'suspicious_code';
            highCount++;
            break;
          case 'suspiciousRequire':
            severity = 'high';
            category = 'suspicious_import';
            highCount++;
            break;
          case 'homeAccess':
            severity = 'critical';
            category = 'sandbox_escape';
            criticalCount++;
            break;
          case 'envExtraction':
            severity = 'medium';
            category = 'env_extraction';
            mediumCount++;
            break;
          case 'suspiciousTLD':
            severity = 'medium';
            category = 'suspicious_network';
            mediumCount++;
            break;
          case 'webhookPattern':
            severity = 'info';
            category = 'network_endpoint';
            infoCount++;
            break;
          default:
            severity = 'info';
            category = 'other';
            infoCount++;
        }
        
        findings.push({
          file: path,
          pattern: patternName,
          severity,
          category,
          matches: matches.slice(0, 3),
        });
        
        if (severity === 'critical' || severity === 'high') {
          vulnerabilities.push({
            file: path,
            type: patternName,
            severity,
            description: `Found ${matches.length} occurrence(s) of ${patternName}`,
          });
        }
      }
    }
  }
  
  const deductions = (criticalCount * 25) + (highCount * 15) + (mediumCount * 5) + (infoCount * 1);
  const score = Math.max(0, 100 - deductions);
  
  return {
    findings,
    vulnerabilities,
    score,
    summary: {
      critical: criticalCount,
      high: highCount,
      medium: mediumCount,
      info: infoCount,
    },
  };
}

export default async function handler(request) {
  const url = new URL(request.url);
  
  if (url.pathname === '/api/audit' && request.method === 'GET') {
    const target = url.searchParams.get('target');
    
    if (!target) {
      return new Response(JSON.stringify({ error: 'Missing target parameter' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    
    const repoInfo = extractRepoInfo(target);
    if (!repoInfo) {
      return new Response(JSON.stringify({ error: 'Invalid repository URL. Provide a GitHub URL.' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    
    const agentId = request.headers.get('X-Agent-ID') || 'anonymous';
    const payment = await verifyPayment(request);
    
    if (!payment.paid) {
      const rateLimit = checkRateLimit(agentId);
      if (!rateLimit.allowed) {
        return new Response(
          JSON.stringify({
            error: 'Rate limit exceeded',
            message: `Free tier: 1 scan per 24 hours. Try again in ${rateLimit.remainingHours} hours.`,
            upgrade: 'Add x402 payment header for unlimited scans',
          }),
          {
            status: 429,
            headers: {
              'Content-Type': 'application/json',
              'Retry-After': rateLimit.remainingHours.toString(),
            },
          }
        );
      }
    }
    
    try {
      const files = await fetchGitHubRepo(repoInfo.owner, repoInfo.repo);
      const results = scanContent(files);
      
      if (!payment.paid) {
        updateRateLimit(agentId);
      }
      
      return new Response(
        JSON.stringify({
          success: true,
          target: target,
          agent: agentId,
          scanType: payment.paid ? 'paid' : 'free',
          ...results,
        }),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }
      );
    } catch (error) {
      return new Response(
        JSON.stringify({ error: error.message }),
        {
          status: 500,
          headers: { 'Content-Type': 'application/json' },
        }
      );
    }
  }
  
  if (url.pathname === '/api/audit' || url.pathname === '/') {
    return new Response(
      JSON.stringify({
        name: 'Avi Security Auditor API',
        version: '1.0.0',
        endpoints: {
          audit: 'GET /api/audit?target={repo-url}',
        },
        headers: {
          'X-Agent-ID': 'Your agent ID for rate limiting',
          'x402-payment': 'Payment header for paid tier (optional)',
        },
        tiers: {
          free: '1 scan per 24 hours per agent',
          paid: 'Unlimited scans via x402 payment',
        },
      }),
      {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }
    );
  }
  
  return new Response(JSON.stringify({ error: 'Not found' }), {
    status: 404,
    headers: { 'Content-Type': 'application/json' },
  });
}
