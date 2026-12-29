import { z } from 'zod';

export type Parameter = {
  type: string;
  name?: string;
  indexed?: boolean;
  components?: Parameter[];
};
const parameter: z.ZodType<Parameter> = z.lazy(() =>
  z.object({
    type: z.string(),
    name: z.string().optional(),
    indexed: z.boolean().optional(),
    components: z.array(parameter).optional(),
  }),
);
export const entry = z.object({
  type: z.string(),
  name: z.string().optional(),
  inputs: z.array(parameter).optional(),
  outputs: z.array(parameter).optional(),
  stateMutability: z.string().optional(),
  anonymous: z.boolean().optional(),
  constant: z.boolean().optional(),
  payable: z.boolean().optional(),
});
export function parameterType(value: Parameter): string {
  return value.type.startsWith('tuple')
    ? `(${(value.components ?? []).map(parameterType).join(',')})${value.type.slice(5)}`
    : value.type.replace(/^(u?int)(?=$|\[)/u, (_match, integer: string) => integer + '256');
}
export function abiMethods(source: readonly unknown[]) {
  return source.flatMap((value) => {
    const parsed = entry.safeParse(value);
    if (!parsed.success || parsed.data.type !== 'function' || !parsed.data.name) return [];
    const item = parsed.data;
    const mutability =
      item.stateMutability ?? (item.constant ? 'view' : item.payable ? 'payable' : 'nonpayable');
    return [
      {
        signature: `${item.name}(${(item.inputs ?? []).map(parameterType).join(',')})`,
        effect: ['pure', 'view'].includes(mutability) ? ('READ' as const) : ('WRITE' as const),
        mutability,
        inputs: (item.inputs ?? []).map((input) => ({
          name: input.name ?? '',
          type: parameterType(input),
        })),
        outputs: (item.outputs ?? []).map((output) => ({
          name: output.name ?? '',
          type: parameterType(output),
        })),
      },
    ];
  });
}
