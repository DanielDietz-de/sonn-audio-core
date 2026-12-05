/**
 * @file Regression gate for documentation of the native OIDC change set.
 * Check file headers and documented named functions, including test fixtures and
 * the modified legacy authentication boundaries. The upstream project as a whole
 * is not subject to a newly imposed blanket documentation requirement.
 * Pass --with-admin-ui when the matching UI checkout is present under data/module_code/adminui.
 */
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const root = path.resolve(__dirname, '..');
const withAdminUi = process.argv.includes('--with-admin-ui');
const files = [
  'src/config/oidc.ts',
  'src/config/managedUpdates.ts',
  'src/adapters/http/adminApi/auth/oidcClient.ts',
  'src/adapters/http/adminApi/auth/oidcHandlers.ts',
  'src/adapters/http/adminApi/auth/oidcTransactions.ts',
  'src/adapters/http/adminApi/auth/oidcRequestPolicy.ts',
  'tests/oidc.test.ts',
  'tests/oidcProtocol.test.ts',
  'tests/oidcSession.test.ts',
  'data/module_code/adminui/scripts/oidc-browser-check.mjs',
];
const targetFunctions = {
  'src/adapters/http/adminApi/auth/adminSessionStore.ts': [
    'parseCookies',
    'extractSessionId',
    'extractExplicitSessionId',
    'constructor',
    'load',
    'persist',
    'cleanupExpired',
    'getFromRequest',
    'create',
    'clearFromRequest',
    'buildCookie',
    'buildExpiredCookie',
    'buildExpiredCookies',
    'buildExpiredOidcCookie',
    'buildLocalLoginCookies',
    'isPublicAdminApiRoute',
  ],
  'src/adapters/http/adminApi/auth/authHandlers.ts': [
    'buildAuthRoutes',
    'handleAuthSetup',
    'handleAuthLogin',
    'handleAuthMe',
    'handleAuthLogout',
  ],
  'src/adapters/http/adminApi/adminApiHandler.ts': ['handle'],
  'src/adapters/http/adminApi/misc/miscHandlers.ts': ['handleInfo', 'buildMiscRoutes', 'rejectManagedSoftwareUpdate'],
  'src/application/auth/localUsers.ts': ['hasCompletedOidcEnrollment', 'isAdminLoginRequired'],
  'src/application/alerts/alertClipDuration.ts': ['cacheKey', 'remember', 'probeAlertDurationSeconds'],
  'data/module_code/adminui/src/admin/services/auth.ts': [
    'canStartOidcLogin',
    'startOidcLogin',
    'consumeOidcLoginError',
    'fetchAdminSession',
    'logoutAdmin',
  ],
  'data/module_code/adminui/src/admin/services/statusApi.ts': ['fetchStatus'],
  'data/module_code/adminui/src/admin/features/LoginView.tsx': ['LoginView'],
  'data/module_code/adminui/src/admin/App.tsx': ['AppRoot', 'refreshApiStatus', 'handleSignOut'],
};
let count = 0,
  missing = [];
for (const rel of [...files, ...Object.keys(targetFunctions)].filter(
  (file) => withAdminUi || !file.startsWith('data/module_code/adminui/'),
)) {
  const body = fs.readFileSync(path.join(root, rel), 'utf8');
  if (!/^\/\*\*[\s\S]*?@file[\s\S]*?\*\//.test(body)) missing.push(rel + ': missing @file header');
  const sf = ts.createSourceFile(rel, body, ts.ScriptTarget.Latest, true);
  const wanted = targetFunctions[rel];
  const found = new Set();
  /** Visit named function implementations and function-valued declarations. */
  function visit(n) {
    let name = null,
      docNode = n;
    if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name && n.body) name = n.name.getText(sf);
    else if (ts.isConstructorDeclaration(n) && n.body) name = 'constructor';
    else if (
      ts.isVariableDeclaration(n) &&
      n.initializer &&
      (ts.isArrowFunction(n.initializer) ||
        ts.isFunctionExpression(n.initializer) ||
        (ts.isCallExpression(n.initializer) && n.initializer.expression.getText(sf) === 'React.useCallback'))
    ) {
      name = n.name.getText(sf);
      docNode = n.parent.parent;
    }
    if (name && (!wanted || wanted.includes(name))) {
      found.add(name);
      count++;
      if (!ts.getJSDocCommentsAndTags(docNode).length) missing.push(rel + ': ' + name);
    }
    ts.forEachChild(n, visit);
  }
  visit(sf);
  if (wanted) for (const name of wanted) if (!found.has(name)) missing.push(rel + ': function not found: ' + name);
}
console.log('OIDC module and changed-function documentation audit:', count, 'named functions checked;', missing.length, 'missing');
for (const m of missing) console.log(m);
process.exitCode = missing.length ? 1 : 0;
