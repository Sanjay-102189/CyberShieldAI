import type {
  AIExplanationInput,
  AIProviderStructuredOutput,
} from './aiExplanation.types.js';

export interface AIExplanationProvider {
  readonly name: string;
  explainScan(
    input: AIExplanationInput,
    signal?: AbortSignal,
  ): Promise<AIProviderStructuredOutput>;
}
