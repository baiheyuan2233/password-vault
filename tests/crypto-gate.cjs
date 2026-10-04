const {webcrypto}=require('crypto');
// Holds one actual WebCrypto result to deterministically expose lifecycle races.
// Encryption/decryption themselves use the runtime's cryptographic engine.
module.exports=function cryptoGate(method){
  let armed=false,release,notify;
  const started=new Promise(resolve=>{notify=resolve;});
  const subtle=new Proxy(webcrypto.subtle,{get(target,property){
    const original=target[property];if(typeof original!=='function')return original;
    return (...args)=>{
      const result=original.apply(target,args);
      if(property!==method||!armed)return result;
      armed=false;
      return result.then(value=>new Promise(resolve=>{release=()=>resolve(value);notify();}));
    };
  }});
  return {crypto:{subtle,getRandomValues:values=>webcrypto.getRandomValues(values)},arm(){armed=true;},started,release(){release();}};
};
