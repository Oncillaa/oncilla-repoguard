// Fabricated examples only. This source is never treated as a real repository.
export const demoFiles = () => [
  ['README.md','# Northline station\n\nLocal sample application.'],
  ['LICENSE','MIT License\nFictional example.'],
  ['.gitignore','node_modules/\n.env\ncoverage/'],
  ['package.json', JSON.stringify({name:'northline-demo',version:'1.0.0',dependencies:{'sample-view':'*','sample-index':'1.4.0','display-kit':'^2.2.0'},devDependencies:{'fixture-runner':'1.1.0'}})],
  ['src/settings.js', ['// Fictional fixture: no real service or credential.', 'export const region = "north";', 'const api_key = "' + ['nR2','k9V','e7Q','p5T','z1A','u8F'].join('')+'";'].join('\n')],
  ['src/render.js','export const lane = value => String(value);'],
  ['src/layout.css','.reader { display: grid; }'],
  ['docs/architecture.md','# Northline\n\nThe reader and index are independent.'],
  ['test/render.test.js','// Synthetic test marker; RepoGuard never runs it.'],
].map(([path,text])=>({path,text,size:new TextEncoder().encode(text).length}));
