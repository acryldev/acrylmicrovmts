/**
 * Policy: which host, which method, which path, which secret.
 *
 * Deny by default. A service rule is the only way a request can leave the broker
 * with a credential attached, and every part of the rule is checked before the
 * vault is opened. Hosts are exact strings; wildcards are deliberately not
 * supported, because `*.example.com` is an exfiltration path with extra steps.
 */

import { fail } from "../errors.js";
import type { BrokerPolicy, ServiceRule } from "./types.js";

export function findService(policy: BrokerPolicy, hostname: string): ServiceRule | undefined {
  const host = hostname.toLowerCase();
  return policy.services.find((service) =>
    service.hosts.some((allowed) => allowed.toLowerCase() === host),
  );
}

export function assertAllowed(params: {
  service: ServiceRule;
  method: string;
  pathname: string;
}): void {
  const method = params.method.toUpperCase();
  const methods = params.service.methods ?? ["GET"];
  if (!methods.includes(method as (typeof methods)[number])) {
    fail("E903", `${method} is not allowed for ${params.service.id}`);
  }

  const prefixes = params.service.pathPrefixes ?? ["/"];
  const path = params.pathname === "" ? "/" : params.pathname;
  if (!prefixes.some((prefix) => path.startsWith(prefix))) {
    fail("E903", `${path} is outside the allowed paths for ${params.service.id}`);
  }
}

/** Validate a policy at startup rather than discovering mistakes on first use. */
export function assertPolicyIsSane(policy: BrokerPolicy): void {
  const ids = new Set<string>();
  for (const service of policy.services) {
    if (ids.has(service.id)) fail("E806", `duplicate service id ${service.id}`);
    ids.add(service.id);
    if (service.hosts.length === 0) fail("E806", `service ${service.id} has no hosts`);
    for (const host of service.hosts) {
      if (host.includes("*")) {
        fail("E806", `service ${service.id}: wildcard hosts are not allowed (${host})`);
      }
      if (host.includes("/") || host.includes(":")) {
        fail("E806", `service ${service.id}: host must be a bare hostname (${host})`);
      }
    }
  }
}
