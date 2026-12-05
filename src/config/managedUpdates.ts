/**
 * @file Deployment-owned software update policy.
 * Externally managed installations replace the complete, qualified artifact instead
 * of modifying their live Core, web bundles or npm packages in place.
 */

/**
 * Determine whether built-in software installation is disabled by the deployment.
 * @param env Process environment, injectable for deterministic tests.
 * @returns True for an opted-in externally managed installation. An invalid
 * non-empty value fails closed rather than accidentally permitting mutation.
 */
export function areSoftwareUpdatesManaged(env: NodeJS.ProcessEnv = process.env): boolean {
  const setting = env.SONN_MANAGED_UPDATES?.trim().toLowerCase();
  return Boolean(setting && setting !== 'false');
}
