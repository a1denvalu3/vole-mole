foreach e : ['keys', 'pomfrit', 'ihat', 'unbound_ihat', 'act', 'cashu', 'cashu_vectors']
  exe = executable('example_' + e, e + '.cpp',
    dependencies : vole_mole_dep,
  )
  if e != 'cashu_vectors'
    test('example-' + e.replace('_', '-'), exe, suite : 'examples', timeout : 300)
  endif
endforeach
