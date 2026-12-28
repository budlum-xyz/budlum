// Copyright budlum-xyz (https://github.com/budlum-xyz)
// Licensed under PolyForm Shield License 1.0.0.
//
// The redirect rules that hand the visited address to the resolver. A static
// rule cannot name the extension's own origin (it is assigned at install and
// `__MSG_@@extension_id__` is not substituted in a rules file), so `rules.json`
// only sends a name to the resolver and these rules, derived from the same
// conditions, add the address.

export function targetRules(staticRules, resolverUrl) {
  return staticRules.map((rule) => ({
    id: rule.id,
    priority: rule.priority + 1,
    action: {
      type: "redirect",
      redirect: { regexSubstitution: resolverUrl + "?target=\\0" }
    },
    condition: rule.condition
  }));
}
