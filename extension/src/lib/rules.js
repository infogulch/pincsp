// Build declarativeNetRequest dynamic rules from user policies.
// Each enabled policy generates a rule that REPLACES (operation: "set")
// the Content-Security-Policy response header on main_frame and sub_frame responses.

import { validateCsp } from "./csp.js";
import { computePolicyPriority, parseUrlPattern } from "./patterns.js";

/**
 * Convert the user's policy list into Chrome declarativeNetRequest rules.
 * Only enabled, syntactically valid policies produce rules.
 * Rule IDs are assigned sequentially starting at 1 so full-sync replacements
 * via updateDynamicRules never collide.
 */
export function buildDnrRules(policies) {
  if (!Array.isArray(policies)) return [];
  const rules = [];
  let nextId = 1;

  for (let i = 0; i < policies.length; i++) {
    const record = policies[i];
    if (!record?.enabled) continue;

    const parsed = parseUrlPattern(record.url_pattern);
    if (!parsed.ok) continue;

    const validCsp = validateCsp(record.policy);
    if (!validCsp.ok) continue;

    rules.push({
      id: nextId++,
      priority: computePolicyPriority(parsed, i),
      action: {
        type: "modifyHeaders",
        responseHeaders: [
          {
            header: "Content-Security-Policy",
            operation: "set",
            value: validCsp.value,
          },
        ],
      },
      condition: {
        regexFilter: parsed.regexFilter,
        isUrlFilterCaseSensitive: true,
        resourceTypes: ["main_frame", "sub_frame"],
      },
    });
  }

  return rules;
}
