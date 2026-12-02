#!/usr/bin/env python3
"""Build terminal-labs/index.html (single file, no network). Run from anywhere."""
import os
d=os.path.dirname(os.path.abspath(__file__));s=os.path.join(d,'src')
order=['engine.js','labs1.js','shell.js','labs2.js','labs3.js','labs4.js','labs5.js','labs6.js','registry.js','qs1.js','qs2.js','qs3.js','qs4.js','ex1.js','ex2.js','ex3.js','ex4.js','ex5.js','merge.js']
js=''.join(open(os.path.join(s,f)).read()+'\n' for f in order)
css=open(os.path.join(s,'app.css')).read();app=open(os.path.join(s,'app.js')).read()
html=f'''<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="GSEC Terminal Labs"><meta name="theme-color" content="#1f5eff"><title>GSEC Terminal Labs</title><style>{css}</style></head><body><main id="view"></main><nav><button data-t="home" class="on">Home</button><button data-t="labs">Labs</button><button data-t="quiz">Questions</button><button data-t="cards">Cards</button></nav><script>{js}\n{app}</script></body></html>'''
open(os.path.join(d,'index.html'),'w').write(html);print('built',len(html))
