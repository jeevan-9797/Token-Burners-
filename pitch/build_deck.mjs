import fs from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";


const workspaceDir = "C:\\Users\\admin\\OneDrive\\Documents\\GitHub\\Token-Burners-";
const pitchDir = path.join(workspaceDir, "pitch");
const buildDir = path.join(pitchDir, ".build");
const buildId=Date.now().toString(36);
const finalPath = path.join(buildDir, "validated", "chainproof-pitch-"+buildId+".pptx");
const deliverablePath = path.join(pitchDir, "output", "chainproof-pitch.pptx");
const runtimePython = "C:\\Program Files\\WindowsApps\\OpenAI.CodexPrimaryRuntime.v26-1218-836-0_26.1218.836.0_x64__3k8sg7r9htsxt\\dependencies\\python\\python.exe";
const runtimeNodeModules = "C:\\Program Files\\WindowsApps\\OpenAI.CodexPrimaryRuntime.v26-1218-836-0_26.1218.836.0_x64__3k8sg7r9htsxt\\dependencies\\node\\node_modules";
process.env.RUNTIME_NODE_MODULES = runtimeNodeModules;
const { Presentation, PresentationFile } = await import(pathToFileURL(path.join(runtimeNodeModules, "@oai", "artifact-tool", "dist", "artifact_tool.mjs")).href);
const skillDir = "C:\\Users\\admin\\.codex\\plugins\\cache\\openai-primary-runtime\\presentations\\26.1218.11356\\skills\\presentations";
const utils = await import(pathToFileURL(path.join(skillDir, "container_tools", "artifact_tool_utils.mjs")).href);
const font = await utils.resolvePresentationFont({ fontFamily: "Arial" });
const W=1280, H=720;
const C={bg:"#0B1220",panel:"#121D30",panel2:"#17253B",ink:"#F4F7FB",muted:"#AAB8CC",line:"#2B3A52",mint:"#64E6C4",blue:"#77B7FF",amber:"#FFC96B",coral:"#FF7A7A",green:"#14372F",red:"#40232B",gold:"#3B3020"};
await fs.mkdir(buildDir,{recursive:true});
await fs.mkdir(path.dirname(finalPath),{recursive:true});
const p=Presentation.create({slideSize:{width:W,height:H}});
function sh(s,n,x,y,w,h,fill="none",stroke="none",sw=0,g="rect"){return s.shapes.add({name:n,geometry:g,position:{left:x,top:y,width:w,height:h},fill,line:{style:"solid",fill:stroke,width:sw}})}
function tx(s,n,t,x,y,w,h,size="16pt",color=C.ink,bold=false,align="left"){const a=sh(s,n,x,y,w,h);a.text=t;a.text.style={typeface:font,fontSize:size,color,bold,alignment:align,wrap:true};return a}
function box(s,n,x,y,w,h,fill=C.panel,stroke=C.line){sh(s,n+"-bg",x,y,w,h,fill,stroke,1,"roundRect")}
function base(s,n,section,title,sub){s.background.fill=C.bg;tx(s,"section-"+n,"CHAINPROOF  /  "+section.toUpperCase(),64,30,700,26,"10pt",C.mint,true);tx(s,"title-"+n,title,64,68,1152,58,"29pt",C.ink,true);tx(s,"subtitle-"+n,sub.replace(/\.$/,""),64,132,1152,38,"14pt",C.muted);sh(s,"rule-"+n,64,183,1152,1,C.line);tx(s,"footer-"+n,"CHAINPROOF  •  Hackathon pitch  •  Submission deadline: 24 Dec 2026",64,682,930,18,"9pt","#8291A7");tx(s,"page-"+n,String(n).padStart(2,"0")+" / 07",1124,676,92,22,"9pt",C.muted,false,"right")}
function note(s,text,src=[]){s.speakerNotes.text=[text,...(src.length?["Sources: "+src.join(" | ")]:[])]}
const ss=[];

// 1 — Problem
{
 const s=p.slides.add();ss.push(s);s.background.fill=C.bg;sh(s,"cover-accent",0,0,12,H,C.mint);
 tx(s,"section-1","CHAINPROOF  /  REVIEW DEPENDENCY CHANGES",72,42,760,26,"10pt",C.mint,true);
 tx(s,"title-1","A dependency update can change what runs",72,108,566,104,"32pt",C.ink,true);
 tx(s,"subtitle-1","A small version bump can add install-time behavior a reviewer needs to see",76,232,520,70,"18pt",C.muted);
 box(s,"patch-card",682,82,518,440,C.panel,C.line);
 tx(s,"patch-caption","SYNTHETIC FIXTURE  ·  npm:demo-lib",710,108,455,24,"10pt",C.blue,true);
 tx(s,"old-label","BASE  ·  1.0.0",712,160,180,24,"11pt",C.muted,true);
 tx(s,"old-code",'{\n  "name": "demo-lib",\n  "version": "1.0.0"\n}',712,194,438,92,"14pt",C.ink);
 sh(s,"patch-diff",708,316,460,92,C.green);
 tx(s,"new-label","HEAD  ·  1.0.1",728,327,176,22,"10pt",C.mint,true);
 tx(s,"new-code",'"scripts": { "install": "echo synthetic fixture" }',728,357,420,38,"13pt",C.ink);
 tx(s,"patch-note","Fixture example; the command is not executed.",712,444,444,30,"10pt",C.muted);
 sh(s,"path-ring",84,394,78,78,"none","#1E344A",2,"ellipse");sh(s,"path-dot",102,412,42,42,C.panel2,"none",0,"ellipse");
 tx(s,"path-arrow","→",174,408,56,42,"24pt",C.mint,true);
 tx(s,"path-note","Review the behavior change, not only the version.",242,397,360,62,"14pt",C.ink,true);
 tx(s,"footer-1","Synthetic fixture example  •  No live registry artifact shown",72,675,760,18,"9pt","#8291A7");
 note(s,"A small dependency update can add install-time behavior. The checked-in synthetic hook fixture changes demo-lib from 1.0.0 to 1.0.1 and adds an install script. This is a review signal in a synthetic example, not evidence of malware or a live registry package.",["contracts/hook.json","chainproof/services/demo_cases/hook/head/package.json"]);
}

// 2 — Reviewer decision / competitors
{
 const s=p.slides.add();ss.push(s);base(s,2,"Reviewer decision","What does the reviewer need to decide?","Show the change, evidence, uncertainty, and policy outcome in one review.");
 const items=[["01","What changed?","Package, version, and new behavior",C.blue],["02","What can it reach?","Path found, or an explicit unknown",C.amber],["03","Why this result?","Evidence locations and review reasons",C.mint],["04","What should happen?","Allow, warn, or block",C.coral]];
 items.forEach((r,i)=>{let y=206+i*82;box(s,"decision-"+i,64,y,526,68,C.panel,C.line);sh(s,"decision-dot-"+i,80,y+13,40,40,C.panel2,"none",0,"ellipse");tx(s,"decision-num-"+i,r[0],80,y+13,40,40,"10pt",r[3],true,"center");tx(s,"decision-head-"+i,r[1],138,y+5,420,25,"14pt",C.ink,true);tx(s,"decision-body-"+i,r[2],138,y+31,420,24,"10pt",C.muted)});
 box(s,"comparison",622,206,594,315,C.panel,C.line);tx(s,"comparison-head","Documented scope in adjacent tools",650,225,538,30,"15pt",C.ink,true);
 const rows=[["GitHub Dependency Review","Dependency diffs + advisory / license context",C.blue],["OSV-Scanner","OSV matching + selected call analysis",C.amber],["Socket","Package behavior signals + reachability modes",C.mint]];
 rows.forEach((r,i)=>{let y=278+i*68;sh(s,"comp-line-"+i,650,y+5,7,42,r[2]);tx(s,"comp-name-"+i,r[0],670,y,510,23,"11pt",C.ink,true);tx(s,"comp-copy-"+i,r[1],670,y+25,510,30,"10pt",C.muted)});
 tx(s,"compare-caveat","Documented scope, not a measured accuracy ranking.",650,487,538,24,"10pt",C.amber);
 tx(s,"source-line-2","Official docs summarized in research/competitor-comparison.md",64,647,1070,18,"9pt","#8291A7");
 note(s,"The review decision needs four answers. The tool cards summarize the official documentation in the existing competitor comparison. The docs show overlapping dependency and PR workflows, with different documented evidence. This does not rank accuracy or imply a product lacks a capability that the reviewed pages do not describe.",["https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review","https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/reviewing-dependency-changes-in-a-pull-request","https://google.github.io/osv-scanner/usage/scan-source","https://google.github.io/osv-scanner/github-action/","https://docs.socket.dev/docs/socket-for-github","https://docs.socket.dev/docs/reachability-analysis","research/competitor-comparison.md"]);
}

// 3 — Solution, technology, innovation angle
{
 const s=p.slides.add();ss.push(s);base(s,3,"Evidence to policy","Compare versions, then show the evidence","A version delta becomes a reviewable report and an explicit policy decision.");
 const xs=[64,350,636,922], labels=[["BASE + HEAD","Package inputs"],["COMPARE","Version and capability delta"],["EVIDENCE","Reason · path · coverage"],["POLICY","ALLOW · WARN · BLOCK"]];
 labels.forEach((r,i)=>{box(s,"flow-"+i,xs[i],226,230,136,i===3?C.green:C.panel,C.line);tx(s,"flow-k-"+i,r[0],xs[i]+18,244,195,22,"10pt",[C.blue,C.amber,C.mint,C.coral][i],true);tx(s,"flow-t-"+i,r[1],xs[i]+18,280,195,52,"14pt",C.ink,i===3);if(i<3)tx(s,"flow-arrow-"+i,"→",xs[i]+238,270,44,42,"20pt",C.mint,true,"center")});
 box(s,"example",64,397,670,126,C.panel,C.line);tx(s,"example-head","Hook fixture evidence",88,414,610,24,"12pt",C.ink,true);tx(s,"example-line","NEW_HOOK  ·  package.json:5",88,449,610,28,"15pt",C.mint,true);tx(s,"example-sub","BLOCK  ·  score 70  ·  complete coverage  ·  install reachability",88,483,610,24,"10pt",C.muted);
 box(s,"stack",764,397,452,126,C.panel2,C.line);tx(s,"stack-head","Project stack",788,414,400,24,"12pt",C.blue,true);tx(s,"stack-copy","Python · FastAPI · Pydantic\nAnalyzer interface · SQLite store",788,449,400,52,"13pt",C.ink,true);
 box(s,"innovation",64,548,1152,77,C.gold,C.line);tx(s,"innovation-head","Innovation angle to validate",88,560,260,22,"11pt",C.amber,true);tx(s,"innovation-copy","Connect a package behavior delta to evidence and policy. This is an approach, not a uniqueness claim; Socket also documents behavior signals and reachability.",362,557,824,52,"11pt",C.ink);
 note(s,"The scan flow resolves the old and new package snapshots, analyzes the pair, builds dependency reports, aggregates a decision, and persists the ScanReport. The hook example is from the checked-in contract. The stack labels come from the project dependencies and implementation. Position the innovation as a reviewable link between behavior delta, evidence, and policy; Socket documentation describes overlapping package behavior signals and reachability.",["chainproof/services/scan.py","chainproof/services/interfaces.py","chainproof/services/sqlite_store.py","pyproject.toml","contracts/hook.json","contracts/report.schema.json","research/competitor-comparison.md"]);
}

// 4 — Demo comparison
{
 const s=p.slides.add();ss.push(s);base(s,4,"Demo","Hook versus hook_fixed","The hook report is checked in; Jeevan reports the corrected outcome, with its artifact still pending.");
 box(s,"hook-panel",64,215,548,365,C.red,"#74424B");tx(s,"hook-title","HOOK  ·  SYNTHETIC CONTRACT REPORT",88,235,500,25,"11pt",C.coral,true);tx(s,"hook-decision","BLOCK  ·  SCORE 70",88,280,500,42,"20pt",C.ink,true);tx(s,"hook-reason","NEW_HOOK",88,338,460,26,"14pt",C.amber,true);tx(s,"hook-evidence","package.json:5  ·  new install hook",88,376,460,34,"12pt",C.ink);tx(s,"hook-scope","complete coverage  ·  install reachability",88,422,460,28,"10pt",C.muted);tx(s,"hook-foot","Source: contracts/hook.json",88,526,460,24,"10pt",C.muted);
 box(s,"fixed-panel",668,215,548,365,C.panel,C.mint);tx(s,"fixed-title","HOOK_FIXED  ·  JEEVAN-REPORTED RESULT",692,235,500,25,"11pt",C.mint,true);tx(s,"fixed-decision","ALLOW  ·  SCORE 0",692,280,500,42,"20pt",C.ink,true);tx(s,"fixed-copy","Corrected package result",692,338,460,28,"13pt",C.ink);sh(s,"fixed-placeholder",694,392,492,88,"none",C.amber,2,"rect");tx(s,"fixed-placeholder-copy","REPORT JSON + SCREENSHOT PENDING",712,416,456,36,"12pt",C.amber,true,"center");tx(s,"fixed-foot","Team result supplied by Jeevan; file evidence not checked in.",692,510,490,40,"10pt",C.muted);
 tx(s,"demo-note","No server-connection-error screenshots are used as scan evidence.",64,604,1152,25,"10pt",C.muted);
 note(s,"The checked-in hook contract records score 70 and BLOCK with NEW_HOOK evidence. Jeevan’s latest supplied result says the corrected package scores 0 and ALLOW. The approved hook_fixed report JSON and screenshots are not available in the repository, so the second panel is explicitly labeled as a team-reported result with its artifacts pending. No server connection error screenshot is used as successful scan evidence.",["contracts/hook.json","chainproof/services/demo_cases/hook/head/package.json","Jeevan’s latest verified results supplied for this pitch"]);
}

// 5 — Feasibility/results with separate scopes
{
 const s=p.slides.add();ss.push(s);base(s,5,"Results","Two verification snapshots, kept distinct","Jeevan’s latest integration results sit beside Jyotir’s controlled synthetic fixture measurements.");
 box(s,"controlled",64,208,566,414,C.panel,C.line);tx(s,"controlled-title","CONTROLLED FIXTURES  ·  JYOTIR",88,228,510,26,"11pt",C.blue,true);
 tx(s,"fixture-match","4 / 4",88,270,150,43,"24pt",C.mint,true);tx(s,"fixture-match-label","cases matched",244,280,340,28,"12pt",C.ink);
 tx(s,"fixture-repeat","5 / 5",88,322,150,40,"20pt",C.mint,true);tx(s,"fixture-repeat-label","identical AnalyzerResult JSON runs per case",244,328,340,36,"10pt",C.ink);
 tx(s,"fixture-audit","0 leaks",88,374,150,36,"18pt",C.mint,true);tx(s,"fixture-audit-label","paths · source snippets · lifecycle commands",244,378,340,32,"10pt",C.ink);
 tx(s,"timing-title","Offline median ms · analyze / end-to-end",88,427,500,22,"10pt",C.muted,true);
 const tr=[["clean · npm","3.20 / 7.01"],["hook · npm","3.68 / 7.10"],["review · PyPI","7.53 / 15.11"],["hook_fixed · npm","4.43 / 8.47"]];
 tr.forEach((r,i)=>{let y=456+i*34;tx(s,"timing-row-name-"+i,r[0],90,y,240,24,"10pt",C.ink);tx(s,"timing-row-value-"+i,r[1],354,y,220,24,"10pt",C.mint,true,"right")});
 tx(s,"timing-env","5 runs per case · Windows 11 10.0.26300-SP0 · Python 3.14.0 · 16 CPUs",88,594,510,20,"8pt",C.muted);

 box(s,"integration",658,208,558,414,C.panel2,C.line);tx(s,"integration-title","LATEST INTEGRATION  ·  JEEVAN",684,228,510,26,"11pt",C.amber,true);
 box(s,"backend-count",684,276,236,96,C.panel,C.line);tx(s,"backend-value","261",704,286,110,42,"24pt",C.mint,true);tx(s,"backend-label","backend tests passed",704,330,198,24,"10pt",C.ink);
 box(s,"frontend-count",944,276,236,96,C.panel,C.line);tx(s,"frontend-value","25",964,286,110,42,"24pt",C.blue,true);tx(s,"frontend-label","frontend tests passed",964,330,198,24,"10pt",C.ink);
 tx(s,"scan-title","Registry scans reported successful",684,400,500,24,"12pt",C.ink,true);
 box(s,"npm-chip",684,438,218,54,C.green,"none");tx(s,"npm-scan","npm",684,438,218,54,"14pt",C.mint,true,"center");
 box(s,"pypi-chip",924,438,218,54,C.green,"none");tx(s,"pypi-scan","PyPI",924,438,218,54,"14pt",C.mint,true,"center");
 tx(s,"cases-label","Cases in demo set",684,522,160,22,"10pt",C.muted,true);
 tx(s,"cases-copy","clean · hook · review · hook_fixed",684,550,480,28,"12pt",C.ink,true);
 tx(s,"integration-note","Counts and registry results supplied by Jeevan; no older test totals shown.",684,588,480,28,"9pt",C.amber);
 note(s,"Keep the two evidence scopes separate. Jeevan’s latest verified integration results are 261 backend tests passed, 25 frontend tests passed, and successful npm and PyPI registry scans. The four demo cases are clean, hook, review, and hook_fixed. Jyotir’s separate controlled synthetic fixture results show 4/4 cases matched, identical AnalyzerResult JSON across five repeated runs per case, zero audited leaks, and the listed offline medians. No older analyzer test totals are included here. The timings are fixture measurements, not registry scan benchmarks.",["Jeevan’s latest verified results supplied for this pitch","Jyotir’s controlled synthetic fixture measurements supplied for this pitch","cases/clean/bundle.json","cases/hook/bundle.json","cases/review/bundle.json"]);
}

// 6 — limits
{
 const s=p.slides.add();ss.push(s);base(s,6,"Limits","What these results do not establish","Controlled scans help test the workflow; they do not prove safety or real-world accuracy.");
 const limits=[
 ["01","Synthetic cases do not measure real-world recall or false-positive rate"],
 ["02","Reachability is one hop; dynamic behavior can be unknown with partial coverage"],
 ["03","No path found does not prove a package is safe"],
 ["04","Scores prioritize review; they do not estimate malware probability"],
 ["05","Code is never executed or decoded; optional LLM narration is off by default"]
 ];
 limits.forEach((r,i)=>{let y=207+i*74;box(s,"limit-"+i,64,y,1152,58,i===2?C.gold:C.panel,C.line);sh(s,"limit-dot-"+i,82,y+10,38,38,i===2?"#4A3B25":C.panel2,"none",0,"ellipse");tx(s,"limit-num-"+i,r[0],82,y+10,38,38,"10pt",i===2?C.amber:C.blue,true,"center");tx(s,"limit-copy-"+i,r[1],142,y+8,1036,42,"13pt",C.ink,i===2)});
 note(s,"Set a clear boundary around the evidence. Four synthetic cases cannot measure recall or false-positive rate on real packages. Reachability is one hop and dynamic behavior can remain unknown under partial coverage. Not finding a path is not proof of safety. Scores prioritize review rather than estimating malware probability. The analyzer does not execute or decode code, and optional LLM narration is disabled by default.",["Jyotir’s supplied analyzer limitations for this pitch","contracts/review.json","contracts/report.schema.json"]);
}

// 7 — next and impact
{
 const s=p.slides.add();ss.push(s);base(s,7,"Next steps","Real artifacts, deeper tracing, measured impact","The next proof point is evidence from approved registry packages and wider tracing.");
 box(s,"next-artifacts",64,218,548,306,C.panel,C.line);tx(s,"artifact-head","1  ·  REAL PACKAGE ARTIFACTS",90,244,490,28,"14pt",C.mint,true);
 const a=["Test approved npm and PyPI artifacts","Record versions, provenance, and analyzed files","Compare published packages with reviewed source"];
 a.forEach((t,i)=>{sh(s,"artifact-dot-"+i,92,304+i*58,10,10,C.mint,"none",0,"ellipse");tx(s,"artifact-copy-"+i,t,116,292+i*58,460,38,"11pt",C.ink)});
 box(s,"next-tracing",668,218,548,306,C.panel,C.line);tx(s,"tracing-head","2  ·  DEEPER TRACING",694,244,490,28,"14pt",C.blue,true);
 const b=["Expand beyond one-hop reachability","Measure unresolved and dynamic behavior","Keep uncertainty visible in reviewer evidence"];
 b.forEach((t,i)=>{sh(s,"tracing-dot-"+i,696,304+i*58,10,10,C.blue,"none",0,"ellipse");tx(s,"tracing-copy-"+i,t,720,292+i*58,460,38,"11pt",C.ink)});
 box(s,"impact",64,546,1152,75,C.gold,C.line);tx(s,"impact-title","INTENDED IMPACT",88,560,200,24,"10pt",C.amber,true);tx(s,"impact-copy","Bring package behavior changes and traceable reasons into pull request review. This is a goal, not a measured outcome.",284,554,892,48,"12pt",C.ink);
 tx(s,"deadline","Submission deadline: 24 December 2026  ·  Pending: hook_fixed report JSON + approved demo screenshots",64,641,1152,24,"10pt",C.muted);
 note(s,"Close with what could come next: approved registry artifacts with provenance, comparisons between published packages and source, and deeper tracing with explicit coverage measurements. The intended impact is to give reviewers package behavior changes and traceable reasons in the pull request workflow. We do not yet have reviewer-time, adoption, or risk-reduction measurements. The hook_fixed JSON and approved screenshots are still pending. Submission deadline: 24 December 2026.");
}

for(let i=0;i<ss.length;i++){const png=await p.export({slide:ss[i],format:"png",scale:1});await fs.writeFile(path.join(buildDir,"slide-"+String(i+1).padStart(2,"0")+".png"),new Uint8Array(await png.arrayBuffer()))}
const draft=path.join(buildDir,"candidate.pptx");await (await PresentationFile.exportPptx(p)).save(draft);
const req={requestedSlideCount:7,explicitTotalSlideCount:7,requiredNativeTableOwnerSlides:[],requiredNativeChartOwnerSlides:[]};
const result=await utils.finalizePresentation({...req,workspaceDir,candidatePath:draft,finalPath,pythonExecutable:runtimePython,integrityValidatorPath:path.join(skillDir,"container_tools","inspect_presentation_package_integrity.py"),layoutValidatorPath:path.join(skillDir,"container_tools","inspect_presentation_layout_geometry.py"),layoutArgs:["--expected-slide-size-emu","12192000,6858000","--validate-bullet-geometry","--cover-role","explicit_hybrid"],fontPolicy:{basis:"design",families:[font]},verifyArtifactToolImport:true,receiptPath:path.join(buildDir,"validation-"+buildId+".json")});
await fs.copyFile(finalPath,deliverablePath);
console.log(JSON.stringify({finalPath:deliverablePath,font,result},null,2));


