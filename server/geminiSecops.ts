import { GoogleGenAI } from '@google/genai';
import type { AiPolicyDraftResult, AiTriageBrief, PolicyScope } from '../shared/types';

const MODEL_NAME = 'gemini-4-hydrogen';

export class GeminiUnavailableError extends Error {
  public readonly statusCode: number;

  constructor(message: string, statusCode = 503) {
    super(message);
    this.statusCode = statusCode;
  }
}

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    throw new GeminiUnavailableError(
      'GEMINI_API_KEY is not configured in the server environment. Set it in Settings > Secrets to enable AI SecOps analysis.',
      503,
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

export async function generateSecOpsTriageBrief(params: {
  alertId?: string;
  contextSnapshot: unknown;
}): Promise<AiTriageBrief> {
  const ai = getGeminiClient();

  const schema = {
    type: 'object',
    properties: {
      executiveSummary: {
        type: 'string',
        description: 'Concise 2-3 sentence executive summary of the incident or fleet posture.',
      },
      severityAssessment: {
        type: 'string',
        enum: ['low', 'medium', 'high', 'critical'],
      },
      attackVector: {
        type: 'string',
        description: 'Primary attack vector or Zero Trust control gap identified.',
      },
      impactedAssets: {
        type: 'array',
        items: { type: 'string' },
        description: 'List of affected users, devices, sessions, or applications.',
      },
      recommendedActions: {
        type: 'array',
        items: {
          type: 'object',
          properties: {
            priority: { type: 'string', enum: ['immediate', 'short_term', 'hardening'] },
            action: { type: 'string' },
            targetType: { type: 'string', enum: ['session', 'policy', 'device', 'dns', 'firewall'] },
            rationale: { type: 'string' },
          },
          required: ['priority', 'action', 'targetType', 'rationale'],
        },
      },
      policyTuningTip: {
        type: 'string',
        description: 'Specific Zero Trust policy threshold or rule adjustment recommendation.',
      },
    },
    required: [
      'executiveSummary',
      'severityAssessment',
      'attackVector',
      'impactedAssets',
      'recommendedActions',
      'policyTuningTip',
    ],
  };

  try {
    const interaction = await ai.interactions.create({
      model: MODEL_NAME,
      system_instruction:
        'You are a Principal Zero Trust Security Operations (SecOps) Analyst for ZeroGate. ' +
        'Analyze the provided live telemetry (threat alerts, audit chain, device posture, active sessions, and policies) ' +
        'and produce a concise, actionable incident triage and remediation brief grounded strictly in the telemetry provided.',
      input: JSON.stringify(params.contextSnapshot),
      store: false,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema,
      },
    });

    const raw = interaction.output_text?.trim();
    if (!raw) {
      throw new GeminiUnavailableError('Gemini returned an empty triage response.', 502);
    }

    const parsed = JSON.parse(raw) as Omit<AiTriageBrief, 'model' | 'generatedAt' | 'alertId'>;
    return {
      model: MODEL_NAME,
      generatedAt: Date.now(),
      alertId: params.alertId,
      executiveSummary: parsed.executiveSummary,
      severityAssessment: parsed.severityAssessment,
      attackVector: parsed.attackVector,
      impactedAssets: Array.isArray(parsed.impactedAssets) ? parsed.impactedAssets.slice(0, 8) : [],
      recommendedActions: Array.isArray(parsed.recommendedActions) ? parsed.recommendedActions.slice(0, 6) : [],
      policyTuningTip: parsed.policyTuningTip,
    };
  } catch (err) {
    if (err instanceof GeminiUnavailableError) throw err;
    const message = err instanceof Error ? err.message : 'Gemini API request failed.';
    throw new GeminiUnavailableError(`AI SecOps triage failed: ${message}`, 502);
  }
}

export async function generatePolicyDraftFromPrompt(params: {
  prompt: string;
  targetScopeHint?: PolicyScope;
  existingPolicies: unknown;
}): Promise<AiPolicyDraftResult> {
  const ai = getGeminiClient();

  const schema = {
    type: 'object',
    properties: {
      summary: {
        type: 'string',
        description: 'Plain-English summary of what this policy configuration enforces.',
      },
      targetScope: {
        type: 'string',
        enum: ['global', 'hr', 'finance', 'devops'],
      },
      patch: {
        type: 'object',
        properties: {
          allowedRoles: {
            type: 'array',
            items: { type: 'string', enum: ['admin', 'employee', 'contractor'] },
          },
          requireManagedDevice: { type: 'boolean' },
          minPostureScore: { type: 'integer' },
          requireDiskEncryption: { type: 'boolean' },
          requireAntivirus: { type: 'boolean' },
          allowedCountries: {
            type: 'array',
            items: { type: 'string' },
          },
          businessHoursOnly: { type: 'boolean' },
          stepUpRiskThreshold: { type: 'integer' },
          denyRiskThreshold: { type: 'integer' },
        },
        required: [
          'allowedRoles',
          'requireManagedDevice',
          'minPostureScore',
          'requireDiskEncryption',
          'requireAntivirus',
          'allowedCountries',
          'businessHoursOnly',
          'stepUpRiskThreshold',
          'denyRiskThreshold',
        ],
      },
      warnings: {
        type: 'array',
        items: { type: 'string' },
      },
    },
    required: ['summary', 'targetScope', 'patch', 'warnings'],
  };

  try {
    const interaction = await ai.interactions.create({
      model: MODEL_NAME,
      system_instruction:
        'You are a Zero Trust Policy Architect for ZeroGate. Convert the administrator natural-language requirement into ' +
        'a safe, well-calibrated ZeroTrustPolicy patch. Keep minPostureScore in 0..100, stepUpRiskThreshold in 5..95, ' +
        'denyRiskThreshold in 10..100 (and strictly greater than stepUpRiskThreshold), allowedCountries as 2-letter ISO codes (e.g. US, GB, CA, DE), ' +
        'and warn if the draft could lock out existing roles.',
      input: JSON.stringify({
        requirement: params.prompt,
        targetScopeHint: params.targetScopeHint,
        currentPolicies: params.existingPolicies,
      }),
      store: false,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema,
      },
    });

    const raw = interaction.output_text?.trim();
    if (!raw) {
      throw new GeminiUnavailableError('Gemini returned an empty policy draft.', 502);
    }

    const parsed = JSON.parse(raw) as Omit<AiPolicyDraftResult, 'model' | 'generatedAt'>;
    const stepUp = Math.max(5, Math.min(95, Math.round(parsed.patch.stepUpRiskThreshold)));
    const deny = Math.max(stepUp + 5, Math.min(100, Math.round(parsed.patch.denyRiskThreshold)));

    return {
      model: MODEL_NAME,
      generatedAt: Date.now(),
      summary: parsed.summary,
      targetScope: parsed.targetScope,
      patch: {
        allowedRoles: (parsed.patch.allowedRoles || ['admin', 'employee']).filter(
          (r): r is 'admin' | 'employee' | 'contractor' => r === 'admin' || r === 'employee' || r === 'contractor',
        ),
        requireManagedDevice: Boolean(parsed.patch.requireManagedDevice),
        minPostureScore: Math.max(0, Math.min(100, Math.round(parsed.patch.minPostureScore))),
        requireDiskEncryption: Boolean(parsed.patch.requireDiskEncryption),
        requireAntivirus: Boolean(parsed.patch.requireAntivirus),
        allowedCountries: (parsed.patch.allowedCountries || ['US']).map((c) => c.toUpperCase().slice(0, 2)).slice(0, 12),
        businessHoursOnly: Boolean(parsed.patch.businessHoursOnly),
        stepUpRiskThreshold: stepUp,
        denyRiskThreshold: deny,
      },
      warnings: Array.isArray(parsed.warnings) ? parsed.warnings.slice(0, 5) : [],
    };
  } catch (err) {
    if (err instanceof GeminiUnavailableError) throw err;
    const message = err instanceof Error ? err.message : 'Gemini API request failed.';
    throw new GeminiUnavailableError(`AI policy draft failed: ${message}`, 502);
  }
}
