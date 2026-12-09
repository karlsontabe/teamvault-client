// Petit chargeur pour exécuter les modules TypeScript de src/lib dans Node : ajoute « .ts » aux imports relatifs
// sans extension (le code de l'application est écrit pour le bundler, qui n'en a pas besoin).
export async function resolve(specifier, context, nextResolve) {
  if (/^\.\.?\//.test(specifier) && !/\.[cm]?[jt]sx?$|\.json$/.test(specifier)) {
    try {
      return await nextResolve(`${specifier}.ts`, context);
    } catch {}
  }
  return nextResolve(specifier, context);
}
