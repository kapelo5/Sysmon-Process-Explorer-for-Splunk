const assert=require('assert');const {build,layout}=require('../sysmon_process_explorer/appserver/static/process_tree.js');
const R=(g,p,img,pid,ppid,pimg,cl)=>({ProcessGuid:g,ParentProcessGuid:p,Image:img,ProcessId:pid,ParentProcessId:ppid,ParentImage:pimg,CommandLine:cl||''});
const rows=[R('a','W','C:\\x\\powershell.exe',1,9,'C:\\w\\WmiPrvSE.exe'),R('b','a','C:\\x\\whoami.exe',2,1),R('c','a','C:\\x\\net.exe',3,1),R('d','c','C:\\x\\net1.exe',4,3),R('e','W','C:\\x\\calc.exe',5,9,'C:\\w\\WmiPrvSE.exe'),R('s','s','self.exe',6,6)];
let L=layout(build(rows,''));
const by=Object.fromEntries(L.nodes.map(n=>[n.guid,n]));
assert(by.W.synthetic && by.W.label==='WmiPrvSE.exe (9)' && by.W.depth===0);
assert(by.d.depth===3 && by.s.depth===0 && L.nodes.length===7);
assert(by.a.col===(by.b.col+by.c.col)/2);
// focus on c: ancestors W,a + parent a's whole subtree (sibling b, child d); not e (sibling of the parent)
L=layout(build(rows,'c'));
assert.deepStrictEqual(L.nodes.map(n=>n.guid).sort(),['W','a','b','c','d']);
// focus on d: its parent c's subtree only, plus ancestors
assert.deepStrictEqual(layout(build(rows,'d')).nodes.map(n=>n.guid).sort(),['W','a','c','d']);
// focus on a synthetic parent (opened via PPID)
assert.deepStrictEqual(layout(build(rows,'W')).nodes.map(n=>n.guid).sort(),['W','a','b','c','d','e']);
// loop guard
assert(layout(build([R('x','y','x.exe',1,2),R('y','x','y.exe',2,1)],'')).nodes.length===0);
// "+" markers: focus d -> hidden sibling e under a (via W), W synthetic so a may have older siblings
const more=(f,x)=>Object.fromEntries(layout(build(rows,f,x)).nodes.map(n=>[n.guid,n.more]));
let m=more('d');
assert(m.a && m.c===true && !m.d && !m.W); // c: parent a has hidden child b; a: parent W is synthetic; d: parent c fully drawn
// expand a's children (click + on c): b appears, c loses its +
L=layout(build(rows,'d',{a:1}));
assert.deepStrictEqual(L.nodes.map(n=>n.guid).sort(),['W','a','b','c','d']);
assert(!Object.fromEntries(L.nodes.map(n=>[n.guid,n.more])).c);
// expand W too (older siblings would come from the search): e appears, nobody under W keeps a +
L=layout(build(rows,'d',{a:1,W:1}));
assert(L.nodes.some(n=>n.guid==='e') && !L.nodes.some(n=>n.more));
// no focus: everything drawn, + only under the synthetic parent
m=more('');assert(m.a && m.e && !m.b);
// hidden children: focus d -> b's children? none; a shows hidden child b; expanding a clears it
const hid=(f,x)=>Object.fromEntries(layout(build(rows,f,x)).nodes.map(n=>[n.guid,n.hidden]));
assert(hid('d').a===1 && hid('d').W===1 && hid('d').c===0 && hid('d',{a:1}).a===0);
console.log('ok');
