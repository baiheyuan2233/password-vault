'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const script = fs.readFileSync(require('node:path').join(__dirname,'desktop-bridge.js'),'utf8').replace('__NATIVE_INFO__', '{"version":"4.3.0","captureProtected":true}');
function load(origin='https://vault.local', pathname='/index.html', topFrame=true) {
  const sent=[], events=[], replies=[];
  const context={ location:{origin,pathname}, Event:function(type){this.type=type;}, console };
  context.window=context;
  context.top=topFrame?context:{};
  context.chrome={webview:{postMessage(message){sent.push(message);},addEventListener(name,handler){events.push({name,handler});}}};
  context.dispatchEvent=event=>replies.push(event.type);
  context.__vaultFileResult=(...args)=>replies.push(['file',...args]);
  context.__vaultClipboardResult=(...args)=>replies.push(['clipboard',...args]);
  vm.runInNewContext(script,context);
  return {context,sent,replies,emit:data=>events[0].handler({data})};
}
{
  const {context,sent,replies,emit}=load();
  assert.equal(context.DesktopBridge.version(),'4.3.0');
  assert.equal(JSON.parse(context.DesktopBridge.securityInfo()).captureProtected,true);
  assert.equal(context.DesktopBridge.bioAvailable(),'false');
  context.DesktopBridge.saveFile('backup.json','e30=','application/json','save-1');
  assert.equal(sent[0].method,'saveFile');
  assert.equal(sent[0].requestId,'save-1');
  assert.deepEqual(Array.from(sent[0].args),['backup.json','e30=','application/json']);
  assert.equal(replies.length,0,'saving must not claim success before native acknowledgment');
  emit({kind:'file',id:'save-1',status:'success',message:'saved'});
  assert.deepEqual(replies[0],['file','save-1','success','saved']);
  emit({kind:'file',id:'save-2',status:'cancel'});
  assert.deepEqual(replies[1],['file','save-2','cancel','']);
  emit({kind:'clipboard',id:'copy-1',success:false,message:'busy'});
  assert.deepEqual(replies[2],['clipboard','copy-1',false,'busy']);
  context.DesktopBridge.copySensitive('synthetic',30,'copy-2');
  assert.deepEqual(Array.from(sent[1].args),['synthetic',30]);
  emit({kind:'security',info:{captureProtected:false}});
  assert.equal(JSON.parse(context.DesktopBridge.securityInfo()).captureProtected,false);
  emit({kind:'lock'});
  assert.equal(replies[3],'vault-native-lock');
  context.__vaultLeave=()=>replies.push('ordinary-leave');
  context.__vaultBackground=()=>replies.push('background-time');
  emit({kind:'leave'});
  assert.deepEqual(replies.slice(4),['background-time','ordinary-leave']);
  context.__vaultForeground=()=>replies.push('foreground-return');
  emit({kind:'foreground'});
  assert.equal(replies.at(-1),'foreground-return');
  assert.equal(Object.isFrozen(context.DesktopBridge),true);
}
for (const args of [['https://evil.example','/index.html',true],['http://vault.local','/index.html',true],['https://vault.local','/app.js',true],['https://vault.local','/index.html',false]]) {
  assert.equal(load(...args).context.DesktopBridge,undefined,'untrusted frame must have no native bridge');
}
console.log('PASS: native bridge acknowledgment, frame origin and lifecycle cases');
