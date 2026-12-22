import fs from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { Presentation, PresentationFile } from "@oai/artifact-tool";
const workspaceDir = "C:\\Users\\admin\\OneDrive\\Documents\\GitHub\\Token-Burners-";
const pitchDir = path.join(workspaceDir, "pitch");
const buildDir = path.join(pitchDir, ".build");
const finalPath = path.join(pitchDir, "output", "chainproof-pitch.pptx");
const runtimePython = "C:\\Program Files\\WindowsApps\\OpenAI.CodexPrimaryRuntime.v26-1218-836-0_26.1218.836.0_x64__3k8sg7r9htsxt\\dependencies\\python\\python.exe";
const skillDir = "C:\\Users\\admin\\.codex\\plugins\\cache\\openai-primary-runtime\\presentations\\26.1218.11356\\skills\\presentations";
const utils = await import(pathToFileURL(path.join(skillDir, "container_tools", "artifact_tool_utils.mjs")).href);
const font = await utils.resolvePresentationFont({fontFamily:"Arial"});
const W=1280,H=720;
const C={bg:"#0B1220",panel:"#121D30",panel2:"#17253B",ink:"#F4F7FB",muted:"#AAB8CC",line:"#2B3A52",mint:"#64E6C4",blue:"#77B7FF",amber:"#FFC96B",coral:"#FF7A7A",green:"#14372F",red:"#40232B",gold:"#3B3020"};
await fs.mkdir(buildDir,{recursive:true}); await fs.mkdir(path.dirname(finalPath),{recursive:true});
const p=Presentation.create({slideSize:{width:W,height:H}});
function sh(s,n,x,y,w,h,fill="none",stroke="none",sw=0,g="rect"){return s.shapes.add({name:n,geometry:g,position:{left:x,top:y,width:w,height:h},fill,line:{style:"solid",fill:stroke,width:sw}})}
function tx(s,n,t,x,y,w,h,size="16pt",color=C.ink,bold=false,align="left"){const a=sh(s,n,x,y,w,h);a.text=t;a.text.style={typeface:font,fontSize:size,color,bold,alignment:align,wrap:true};return a}
function box(s,n,x,y,w,h,fill=C.panel,stroke=C.line){sh(s,n+"-bg",x,y,w,h,fill,stroke,1,"roundRect")}
function base(s,n,section,title,sub){s.background.fill=C.bg;tx(s,"section-"+n,"CHAINPROOF  /  "+section.toUpperCase(),64,36,700,28,"10pt",C.mint,true);tx(s,"title-"+n,title,64,78,1150,58,"29pt",C.ink,true);tx(s,"subtitle-"+n,sub.replace(/\.$/,""),64,140,1150,38,"14pt",C.muted);sh(s,"rule-"+n,64,190,1152,1,C.line);tx(s,"footer-"+n,"CHAINPROOF  •  Product concept and controlled synthetic fixtures",64,679,900,18,"9pt","#8291A7");tx(s,"page-"+n,String(n).padStart(2,"0")+" / 06",1124,674,92,24,"9pt",C.muted,false,"right")}
function note(s,text,src=[]){s.speakerNotes.text=[text,...(src.length?["Sources: "+src.join(" | ")]:[])]}
const ss=[];

// 1
{
 const s=p.slides.add();ss.push(s);s.background.fill=C.bg;sh(s,"cover-accent",0,0,12,H,C.mint);
 tx(s,"section-1","CHAINPROOF  /  PULL REQUEST REVIEW",72,46,660,28,"10pt",C.mint,true);
 tx(s,"title-1","A patch adds an install step",72,116,565,120,"35pt",C.ink,true);
 tx(s,"subtitle-1","The diff is one line. The review question is what runs when the package is installed",76,254,515,92,"19pt",C.muted);
 box(s,"patch-card",690,88,500,440,C.panel,C.line);tx(s,"patch-caption","DEPENDENCY PATCH  ·  SYNTHETIC EXAMPLE",720,112,430,28,"10pt",C.blue,true);
 tx(s,"old-label","BASE",724,169,75,24,"10pt",C.muted,true);
 tx(s,"old-code",'{\n  "dependencies": {\n    "demo-lib": "1.2.0"\n  }\n}',724,200,420,128,"16pt",C.ink);
 sh(s,"patch-diff",720,350,440,70,C.green);tx(s,"new-label","HEAD  +",740,358,90,24,"10pt",C.mint,true);tx(s,"new-code",'"scripts": { "install": "…" }',740,385,400,28,"16pt",C.ink);
 tx(s,"patch-note","Illustrative patch fragment; actual fixture command is not shown here.",724,450,430,40,"11pt",C.muted);
 sh(s,"hero-ring1",82,452,80,80,"none","#1E344A",2,"ellipse");sh(s,"hero-ring2",101,471,42,42,C.panel2,"none",0,"ellipse");tx(s,"hero-arrow","→",171,471,60,40,"24pt",C.mint,true);tx(s,"hero-note","Changed source  →  review evidence  →  policy",244,469,340,42,"13pt",C.ink);
 tx(s,"footer-1","CHAINPROOF  •  Pitch walkthrough",72,672,600,20,"9pt","#8291A7");
 note(s,"Open with the reviewer’s moment: a small dependency patch can add an install-time action. ChainProof compares old and new package sources and turns reviewable evidence into a policy result. The patch drawing is illustrative, not a captured customer patch.");
}
// 2
{
 const s=p.slides.add();ss.push(s);base(s,2,"Reviewer decision","What does a reviewer need to decide?","A useful review shows the change, evidence, uncertainty, and policy outcome.");
 const it=[["01","What changed?","New package/version and changed behavior",C.blue],["02","What can it reach?","Relevant path, or explicit unknown / partial state",C.amber],["03","What supports this?","Source locations and inspectable reasons",C.mint],["04","What should happen?","Allow, warn, or block under explicit policy",C.coral]];
 it.forEach((r,i)=>{let y=211+i*88;box(s,"decision-"+i,64,y,540,72);sh(s,"decision-circle-"+i,80,y+15,42,42,C.panel2,"none",0,"ellipse");tx(s,"decision-num-"+i,r[0],80,y+15,42,42,"11pt",r[3],true,"center");tx(s,"decision-head-"+i,r[1],140,y+8,420,28,"15pt",C.ink,true);tx(s,"decision-body-"+i,r[2],140,y+37,430,24,"11pt",C.muted)});
 box(s,"comp",634,211,582,352);tx(s,"comp-head","Documented evidence in adjacent tools",662,230,530,32,"16pt",C.ink,true);
 const rows=[["GitHub Dependency Review","Dependency graph diff + advisory / license context",C.blue],["OSV-Scanner","OSV matching + output; Go call analysis, Rust experimental",C.amber],["Socket","Package behavior signals + documented reachability modes",C.mint]];
 rows.forEach((r,i)=>{let y=285+i*73;sh(s,"comp-mark-"+i,662,y+7,8,42,r[2]);tx(s,"comp-name-"+i,r[0],682,y,498,24,"12pt",C.ink,true);tx(s,"comp-text-"+i,r[1],682,y+25,500,38,"11pt",C.muted)});
 tx(s,"comp-caveat","Docs describe scope; they do not establish a cross-tool accuracy ranking.",662,509,530,32,"10pt",C.amber);
 tx(s,"source-line-2","Sources: official GitHub, OSV-Scanner, Socket docs; see speaker notes.",64,654,1050,18,"9pt","#8291A7");
 note(s,"Frame the reviewer decision as four questions. The comparison summarizes documented capabilities from the official-source research in the repository. It is not a measured ranking and does not imply a tool lacks undocumented features.",["https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review","https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/reviewing-dependency-changes-in-a-pull-request","https://google.github.io/osv-scanner/usage/scan-source","https://google.github.io/osv-scanner/github-action/","https://docs.socket.dev/docs/socket-for-github","https://docs.socket.dev/docs/reachability-analysis","research/competitor-comparison.md (accessed 2026-12-22 UTC)"]);
}
// 3
{
 const s=p.slides.add();ss.push(s);base(s,3,"Evidence to policy","How package sources become policy evidence","Compare old and new package inputs, then tie policy to traceable evidence.");
 const xs=[64,300,536,772,1008], labels=[["OLD SOURCE","Base manifest\nlockfile / package"],["NEW SOURCE","Head manifest\nlockfile / package"],["COMPARE","Changed package\nand capabilities"],["EVIDENCE","Reason + path\ncoverage / reachability"],["POLICY","ALLOW  ·  WARN\nBLOCK"]];
 labels.forEach((r,i)=>{box(s,"node-"+i,xs[i],264,194,154,i===4?C.green:C.panel);tx(s,"node-kicker-"+i,r[0],xs[i]+16,280,162,22,"10pt",[C.blue,C.blue,C.amber,C.mint,C.coral][i],true);tx(s,"node-label-"+i,r[1],xs[i]+16,322,162,66,i<2?"14pt":"15pt",C.ink,i===4);if(i<4)tx(s,"node-arrow-"+i,"→",xs[i]+198,321,38,42,"20pt",C.mint,true,"center")});
 box(s,"example",64,458,744,128);tx(s,"example-head","Fixture evidence example",86,474,680,25,"13pt",C.ink,true);tx(s,"example-main",'NEW_HOOK   ·   package.json:5   ·   "new install hook"',86,511,680,34,"15pt",C.mint,true);tx(s,"example-sub","Contract report: BLOCK  ·  coverage complete  ·  reachability install",86,550,680,24,"10pt",C.muted);
 box(s,"scope",838,458,378,128,C.gold);tx(s,"scope-head","Coverage is part of evidence",860,474,332,24,"12pt",C.amber,true);tx(s,"scope-body","One-hop reachability. Dynamic behavior can remain unknown with partial coverage.",860,509,328,62,"11pt",C.ink);
 note(s,"Walk left to right. The analyzer compares base and head package inputs, derives behavior and reachability evidence, and supplies it to policy. The checked-in hook contract illustrates NEW_HOOK at package.json line 5, complete coverage, and install reachability. Keep coverage visible: a missing path is not proof of safety. Code is never executed or decoded.",["contracts/hook.json","contracts/report.schema.json","research/competitor-comparison.md"]);
}
// 4
{
 const s=p.slides.add();ss.push(s);base(s,4,"Demo","New hook → blocked report → corrected result","Checked-in contract evidence is shown; the missing corrected artifact stays visibly marked.");
 box(s,"demo-patch",64,215,316,376);tx(s,"demo-patch-head","1  ·  NEW HOOK",88,235,264,28,"12pt",C.blue,true);tx(s,"demo-patch-code",'head/package.json\n\n"scripts": {\n  "install":\n    "echo synthetic fixture"\n}',88,280,266,170,"14pt",C.ink);tx(s,"demo-patch-foot","Repository fixture source",88,543,264,24,"10pt",C.muted);
 box(s,"demo-report",408,215,378,376,C.red,"#74424B");tx(s,"demo-report-head","2  ·  BLOCKED REPORT",432,235,330,28,"12pt",C.coral,true);tx(s,"demo-report-code",'{\n  "decision": "BLOCK",\n  "coverage": "complete",\n  "reachability": "install",\n  "reasons": ["NEW_HOOK"]\n}',432,278,330,176,"13pt",C.ink);tx(s,"demo-report-evidence","package.json:5  ·  new install hook",432,482,326,42,"11pt",C.amber,true);tx(s,"demo-report-foot","Source: contracts/hook.json",432,548,326,24,"10pt",C.muted);
 box(s,"corrected",814,215,402,376,C.panel,C.amber);tx(s,"corrected-head","3  ·  CORRECTED RESULT",838,235,350,28,"12pt",C.amber,true);sh(s,"placeholder-frame",846,292,338,184,"none",C.amber,2);tx(s,"placeholder","PLACEHOLDER\nNo checked-in hook_fixed report or screenshot",866,324,298,112,"14pt",C.amber,true,"center");tx(s,"corrected-foot","Hemachandra: provide corrected JSON + screenshot",838,505,350,48,"10pt",C.muted);
 tx(s,"demo-clarifier","The install command is synthetic; this is fixture behavior, not a live package run.",64,612,1148,28,"10pt",C.muted);
 note(s,"Demo the evidence sequence. The package.json fragment is the checked-in hook fixture and the blocked report excerpt is from contracts/hook.json. The corrected result is a placeholder because no hook_fixed report or screenshots are checked in. Do not describe the synthetic command as malicious or executed. Hemachandra should provide approved corrected output and a real screenshot.");
}
// 5
{
 const s=p.slides.add();ss.push(s);base(s,5,"Controlled results","Controlled fixture results, with limits","Synthetic fixture results supplied by Jyotir; five offline runs per case. Not real-world benchmarks.");
 const m=[["4 / 4","controlled cases matched",C.mint],["58 / 58","analyzer checks passing",C.blue],["160 / 160","full repository passing¹",C.amber],["5 / 5","identical JSON per case",C.mint]];
 m.forEach((r,i)=>{let x=64+i*288;box(s,"metric-"+i,x,205,264,84);tx(s,"metric-num-"+i,r[0],x+18,214,112,36,"19pt",r[2],true);tx(s,"metric-label-"+i,r[1],x+132,214,118,54,"10pt",C.ink)});
 tx(s,"timing-head","Offline timing medians (ms)",64,311,456,26,"14pt",C.ink,true);tx(s,"timing-sub","analyze / end-to-end · 5 runs per case",64,339,456,20,"10pt",C.muted);
 const timing=[["clean · npm","3.20 / 7.01"],["hook · npm","3.68 / 7.10"],["review · PyPI","7.53 / 15.11"],["hook_fixed · npm","4.43 / 8.47"]];
 timing.forEach((r,i)=>{let y=368+i*39;box(s,"time-"+i,64,y,456,34,i%2?C.panel:C.panel2,"none");tx(s,"time-name-"+i,r[0],78,y+2,232,28,"10pt",C.ink);tx(s,"time-value-"+i,r[1],316,y+2,190,28,"10pt",C.mint,true,"right")});
 box(s,"audit",544,311,672,204);tx(s,"audit-head","Sanitization audit",568,329,620,26,"13pt",C.ink,true);tx(s,"audit-body","0 leaks: absolute paths, raw source snippets, raw lifecycle command strings.",568,369,610,50,"12pt",C.mint);tx(s,"env","Windows 11 10.0.26300-SP0  ·  Python 3.14.0  ·  16 CPUs",568,431,610,48,"10pt",C.muted);tx(s,"backend","Separate report: Jeevan says 184 backend tests passed; not combined with Jyotir’s 160/160.",568,476,610,34,"9pt",C.amber);
 box(s,"limits",544,531,672,119,C.gold);tx(s,"limits-head","Read the result with these limits",568,543,620,22,"11pt",C.amber,true);tx(s,"limits-body","4 synthetic cases do not measure real-world recall or false-positive rate. Reachability is one hop; dynamic behavior may be unknown with partial coverage; no path found ≠ proof of safety. Scores prioritize review, not malware probability. Code is never executed or decoded. Optional LLM narration is off by default.",568,570,620,68,"9pt",C.ink);
 tx(s,"source-line-5","¹ Analyzer commit 4a46203 on origin/aiml · Jyotir’s supplied controlled fixture results",64,650,1152,18,"8pt","#8291A7");
 note(s,"Describe these as controlled synthetic fixtures only. Four of four cases matched: clean, hook, review, hook_fixed. Jyotir supplied 58/58 analyzer checks and 160/160 full-repository result attributed to analyzer commit 4a46203 on origin/aiml, identical AnalyzerResult JSON across five repeats per case, and the sanitization audit. Timings are medians over five offline runs in the listed environment. Jeevan’s 184 backend tests are separate, not merged into the analyzer total. Limits: no real-world recall or false-positive estimate; one-hop reachability; dynamic unknowns and partial coverage; no-path is not safety; scores prioritize review; no execution or decoding; optional narration disabled by default.");
}
// 6
{
 const s=p.slides.add();ss.push(s);base(s,6,"Next steps","Next: real registry artifacts and deeper tracing","Move from controlled fixtures to evidence that reflects package distribution and application paths.");
 box(s,"real",64,220,548,338);tx(s,"real-head","1  ·  Ground the inputs",90,246,490,30,"16pt",C.mint,true);
 const a=["Capture registry tarballs and metadata for approved test packages","Compare published artifacts with the reviewed source changes","Record provenance, versions, and analyzed files","Exercise the flow in a real pull request with reviewer-facing reports"];
 a.forEach((t,i)=>{sh(s,"real-dot-"+i,92,301+i*54,10,10,C.mint,"none",0,"ellipse");tx(s,"real-copy-"+i,t,116,290+i*54,458,40,"11pt",C.ink)});
 box(s,"trace",668,220,548,338);tx(s,"trace-head","2  ·  Deepen the evidence",694,246,490,30,"16pt",C.blue,true);
 const b=["Expand beyond the current one-hop reachability view","Measure dynamic-language and unresolved behavior coverage","Validate partial / unknown states with realistic packages","Keep policy reasons and evidence reviewable at each step"];
 b.forEach((t,i)=>{sh(s,"trace-dot-"+i,696,301+i*54,10,10,C.blue,"none",0,"ellipse");tx(s,"trace-copy-"+i,t,720,290+i*54,458,40,"11pt",C.ink)});
 box(s,"needed",64,583,1152,60,C.gold);tx(s,"needed-head","Needed from Hemachandra",86,590,232,22,"11pt",C.amber,true);tx(s,"needed-copy","Approved hook_fixed report JSON + screenshot; PR UI screenshots for hook and corrected states; registry artifact samples and provenance.",326,588,854,44,"10pt",C.ink);
 note(s,"End with a concrete next step: obtain real registry artifacts with provenance, compare them with reviewed source, and broaden reachability while measuring unknown coverage. Hemachandra still needs to provide an approved hook_fixed report JSON and screenshot, plus PR UI screenshots showing blocked and corrected states. Registry artifact samples and provenance are also required before making claims about real packages.");
}
for(let i=0;i<ss.length;i++){const png=await p.export({slide:ss[i],format:"png",scale:1});await fs.writeFile(path.join(buildDir,"slide-"+String(i+1).padStart(2,"0")+".png"),new Uint8Array(await png.arrayBuffer()))}
const draft=path.join(buildDir,"candidate.pptx");await (await PresentationFile.exportPptx(p)).save(draft);
const req={requestedSlideCount:6,explicitTotalSlideCount:6,requiredNativeTableOwnerSlides:[],requiredNativeChartOwnerSlides:[]};
const result=await utils.finalizePresentation({...req,workspaceDir,candidatePath:draft,finalPath,pythonExecutable:runtimePython,integrityValidatorPath:path.join(skillDir,"container_tools","inspect_presentation_package_integrity.py"),layoutValidatorPath:path.join(skillDir,"container_tools","inspect_presentation_layout_geometry.py"),layoutArgs:["--expected-slide-size-emu","12192000,6858000","--validate-bullet-geometry","--cover-role","explicit_hybrid"],fontPolicy:{basis:"design",families:[font]},verifyArtifactToolImport:true,receiptPath:path.join(buildDir,"validation.json")});
console.log(JSON.stringify({finalPath,font,result},null,2));






