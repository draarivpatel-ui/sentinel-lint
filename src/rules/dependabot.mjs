import { defineRule } from '../rule-api.mjs';
import { reportFindingLimit } from './helpers.mjs';
import { readYamlFile } from './yaml-file.mjs';
import { mapEntries, resolveNode } from './yaml-reader.mjs';

const MAX_FINDINGS = 100;
const SUPPORTED_ECOSYSTEMS = new Set(['bundler', 'mix', 'pip']);

export const dependabotExternalCode = defineRule({
  id: 'actions/dependabot-external-code',
  title: 'Dependabot allows external code with registry access',
  category: 'actions',
  severity: 'warning',
  cwe: 'CWE-829',
  docsUrl: 'docs/rules.md#actionsdependabot-external-code',
  rationale: 'Code from an updated dependency can access the registries configured for that Dependabot update.',
  fix: 'Remove insecure-external-code-execution or set it to deny.',
  appliesTo: ['.github/dependabot.yml', '.github/dependabot.yaml'],
  check(ctx) {
    const yaml = readYamlFile(ctx);
    const findings = [];
    const seenUpdates = new Set();
    const registryLists = new Map();

    for (const document of yaml.documents) {
      for (const { value } of mapEntries(document, 'updates')) {
        const updates = resolveNode(value);
        if (updates?.kind !== 'seq') continue;
        for (const item of updates.items) {
          const update = resolveNode(item);
          if (update?.kind !== 'map' || seenUpdates.has(update)) continue;
          seenUpdates.add(update);

          const ecosystem = resolveNode(mapEntries(update, 'package-ecosystem')[0]?.value);
          if (ecosystem?.kind === 'scalar' && ecosystem.value !== '' &&
              !SUPPORTED_ECOSYSTEMS.has(ecosystem.value)) continue;

          const allowed = mapEntries(update, 'insecure-external-code-execution')
            .filter(({ value }) => {
              const setting = resolveNode(value);
              return setting?.kind === 'scalar' && setting.value === 'allow';
            });
          if (allowed.length === 0) continue;

          const usesRegistries = mapEntries(update, 'registries').some(({ value }) => {
            const registries = resolveNode(value);
            if (registries?.kind === 'scalar') return registries.value === '*';
            if (registries?.kind !== 'seq') return false;
            if (!registryLists.has(registries)) {
              registryLists.set(registries, registries.items.some((item) => {
                const name = resolveNode(item);
                return name?.kind === 'scalar' && name.value.trim() !== '';
              }));
            }
            return registryLists.get(registries);
          });
          if (!usesRegistries) continue;

          for (const entry of allowed) {
            if (findings.length >= MAX_FINDINGS) {
              reportFindingLimit(ctx, MAX_FINDINGS);
              return findings;
            }
            findings.push({
              ...yaml.position(entry.key.start),
              message: 'Code from an updated dependency can access the registries configured for this Dependabot update. Remove insecure-external-code-execution or set it to deny.',
            });
          }
        }
      }
    }
    return findings;
  },
});
