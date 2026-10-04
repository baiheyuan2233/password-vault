const assert = require('node:assert/strict');
const {createApp} = require('./app-harness.cjs');
const generate = createApp().api.generatePassword;
const base = {length:64,upper:true,lower:true,digits:true,symbols:true,nosimilar:true,symbolsText:'!@',exclude:'aAbB2!'};
for(let i=0;i<100;i++) {
  const password = generate(base);
  assert.equal(password.length,64);
  assert(!/[0Oo1lIaAbB2!]/.test(password),'Excluded characters must never appear');
  assert(/^[A-Za-z0-9@]+$/.test(password),'Only selected symbols are allowed');
  assert(/[A-Z]/.test(password) && /[a-z]/.test(password) && /[0-9]/.test(password) && /@/.test(password),'Every selected type is required');
}
assert.throws(()=>generate({...base,symbolsText:''}),/符号/);
assert.throws(()=>generate({...base,symbolsText:'abc'}),/符号/);
assert.throws(()=>generate({...base,exclude:'0123456789'}),/数字/);
assert.throws(()=>generate({length:18}),/至少/);
assert(/\|/.test(generate({...base,symbolsText:'|',exclude:''})),'Custom punctuation outside defaults is supported');
console.log('PASS: 100 constrained samples, custom punctuation and 4 invalid-rule cases');
