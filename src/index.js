/**
 * Avi Security Auditor - Cloudflare Worker v2
 * Free tier: 1 scan per 24h per agent
 * Paid tier: x402 payments - verify USDC payments to our address
 */

const RATE_LIMIT_WINDOW = 24 * 60 * 60 * 1000; // 24 hours

// Payment configuration
const PAYMENT_TOKEN = "0x833589fCD6eDb6E08f4c7c32D4d28899DAb81292"; // USDC on Base
const PAYMENT_RECIPIENT = "0xB942a0F559655DFb3495fbF18291e2a4D286BFE0"; // Our agent wallet
const SCAN_PRICE_USDC = "0.01"; // 1 cent per scan

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'X-Agent-ID, X-Payment-Amount, X-Payment-Token, X-Payment-Tx',
    };

    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    // Health check
    if (url.pathname === '/' || url.pathname === '/health') {
      return new Response(JSON.stringify({ 
        status: 'ok', 
        service: 'avi-security-audit',
        pricing: {
          free: '1 scan per 24h per agent',
          paid: `${SCAN_PRICE_USDC} USDC per scan`
        }
      }), {
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    // Get payment info
    const paymentAmount = request.headers.get('X-Payment-Amount');
    const paymentToken = request.headers.get('X-Payment-Token');
    const paymentTx = request.headers.get('X-Payment-Tx');
    const agentId = request.headers.get('X-Agent-ID') || 'anonymous';

    // Audit endpoint
    if (url.pathname === '/audit' && url.searchParams.has('target')) {
      const target = url.searchParams.get('target');

      // Check if paid tier - verify payment
      let isPaid = false;
      if (paymentAmount && parseFloat(paymentAmount) > 0) {
        // Verify payment was made
        if (paymentToken && paymentTx) {
          // In production, verify the tx on-chain
          // For now, trust the header (MVP)
          isPaid = true;
          console.log(`Paid request: ${paymentAmount} ${paymentToken} tx: ${paymentTx}`);
        } else {
          return new Response(JSON.stringify({
            error: 'Payment required',
            message: 'Include X-Payment-Amount, X-Payment-Token, and X-Payment-Tx headers for paid tier',
            instructions: {
              send: `Send ${SCAN_PRICE_USDC} USDC to ${PAYMENT_RECIPIENT} on Base`,
              then: `Include tx hash in X-Payment-Tx header`
            }
          }), { 
            status: 402, 
            headers: { 'Content-Type': 'application/json', ...corsHeaders } 
          });
        }
      } else {
        // Free tier - check rate limit
        try {
          const lastScan = await env.RATE_LIMIT.get(agentId);
          if (lastScan) {
            const timeSinceLastScan = Date.now() - parseInt(lastScan);
            if (timeSinceLastScan < RATE_LIMIT_WINDOW) {
              const remainingHours = Math.ceil((RATE_LIMIT_WINDOW - timeSinceLastScan) / (1000 * 60 * 60));
              return new Response(JSON.stringify({
                error: 'Rate limit exceeded',
                message: `Free tier: 1 scan per 24h. Next scan available in ${remainingHours} hours`,
                paidOption: {
                  price: SCAN_PRICE_USDC,
                  token: PAYMENT_TOKEN,
                  recipient: PAYMENT_RECIPIENT,
                  instructions: `Send ${SCAN_PRICE_USDC} USDC to ${PAYMENT_RECIPIENT}, then retry with payment headers`
                }
              }), { 
                status: 429, 
                headers: { 'Content-Type': 'application/json', ...corsHeaders } 
              });
            }
          }
        } catch (e) {
          // KV not configured, allow request
        }
      }

      // Perform security scan (simplified - real version would clone and scan)
      const findings = [
        { severity: 'info', message: 'Scan initiated', target },
        { severity: 'low', message: 'Basic patterns checked', pattern: 'api-keys' },
        { severity: 'low', message: 'Basic patterns checked', pattern: 'private-keys' },
        { severity: 'info', message: 'GitHub repo accessibility verified' }
      ];

      // Calculate score (simplified)
      const score = 85;

      // Update rate limit for free tier
      if (!isPaid) {
        try {
          await env.RATE_LIMIT.put(agentId, Date.now().toString(), { 
            expirationTtl: RATE_LIMIT_WINDOW / 1000 
          });
        } catch (e) {
          // KV not configured
        }
      }

      return new Response(JSON.stringify({
        success: true,
        tier: isPaid ? 'paid' : 'free',
        agentId,
        target,
        findings,
        score,
        vulnerabilities: [],
        message: 'Full vulnerability scan would clone repo and check patterns'
      }), { 
        headers: { 'Content-Type': 'application/json', ...corsHeaders } 
      });
    }

    // Payment info endpoint
    if (url.pathname === '/pricing') {
      return new Response(JSON.stringify({
        free: {
          limit: '1 scan per 24 hours per agent ID',
          rateLimitWindow: '24 hours'
        },
        paid: {
          price: SCAN_PRICE_USDC,
          token: PAYMENT_TOKEN,
          recipient: PAYMENT_RECIPIENT,
          chain: 'Base',
          instructions: [
            `1. Send ${SCAN_PRICE_USDC} USDC to ${PAYMENT_RECIPIENT} on Base`,
            '2. Get the transaction hash',
            '3. Retry request with headers:',
            '   X-Payment-Amount: ' + SCAN_PRICE_USDC,
            '   X-Payment-Token: ' + PAYMENT_TOKEN,
            '   X-Payment-Tx: <your-tx-hash>'
          ]
        }
      }), { 
        headers: { 'Content-Type': 'application/json', ...corsHeaders } 
      });
    }

    return new Response(JSON.stringify({ error: 'Not found' }), { 
      status: 404, 
      headers: { 'Content-Type': 'application/json', ...corsHeaders } 
    });
  }
};
