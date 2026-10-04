async(page)=>{
  const c=await page.context().browser().newContext({serviceWorkers:'block',viewport:{width:390,height:844}});
  try{
    await c.addInitScript(()=>{if(!localStorage.getItem('pwvault.settings.v3'))localStorage.setItem('pwvault.settings.v3',JSON.stringify({welcomed:true,guideSeen:true,autolock:0,snapAuto:0}));});
    const p=await c.newPage();p.setDefaultTimeout(8000);await p.goto('file:///./screenshots/index.html');
    await p.evaluate(async()=>{
      const encoder=new TextEncoder(),salt=new Uint8Array(16).fill(13),iv=crypto.getRandomValues(new Uint8Array(12));
      const base=await crypto.subtle.importKey('raw',encoder.encode('Thousand fixture master 839!'),{name:'PBKDF2'},false,['deriveKey']);
      const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt']);
      const entries=Array.from({length:1000},(_,i)=>({id:'fixture-'+i,title:'负载测试账号 '+String(i).padStart(4,'0'),username:'',account:'synthetic-'+i,password:'fixture secret '+i,phone:'',email:'',category:'测试',url:'',note:'',createdAt:1,updatedAt:1}));
      const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,encoder.encode(JSON.stringify({v:3,entries,trash:[]})));
      const b64=bytes=>{const data=new Uint8Array(bytes);let out='';for(let i=0;i<data.length;i+=16384)out+=String.fromCharCode(...data.subarray(i,i+16384));return btoa(out);};
      localStorage.setItem('pwvault.blob.v1',JSON.stringify({v:4,mode:'password',iter:600000,salt:b64(salt),iv:b64(iv),ct:b64(encrypted),seq:1}));
    });
    await p.reload();const started=Date.now();await p.locator('#pw1').fill('Thousand fixture master 839!');await p.locator('#lock-submit').click();await p.locator('#screen-main').waitFor({state:'visible'});
    const unlockMs=Date.now()-started;const initialCount=await p.locator('#list .entry').count();
    await p.locator('#search').fill('负载测试账号 0999');await p.waitForFunction(()=>document.querySelectorAll('#list .entry').length===1);
    const found=(await p.locator('#list').textContent()).includes('负载测试账号 0999');await p.locator('#search-clear').click();await p.locator('#list-more').click();const all=await p.locator('#list .entry').count();
    await p.screenshot({path:'./screenshots/03-千条记录.png'});
    return {passed:found&&initialCount>0&&initialCount<1000&&all===1000,records:1000,initialRendered:initialCount,allRendered:all,searchFoundLastRecord:found,unlockAndRenderMs:unlockMs,deliveredWebDirectoryTested:true};
  }finally{await c.close();}
}
