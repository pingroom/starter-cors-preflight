import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { validateInput, auditCors, corsPlan, LIMITS, POLICY_HASH } from '../src/cors.js';
import { requestFor, hash } from '../src/model.js';
import { parseStrictJson } from '../src/json.js';
import { CONFIG, id } from '../src/mock.js';
const example = JSON.parse(readFileSync(new URL('../examples/cors.json', import.meta.url)));
const fixture = () => structuredClone(example);
function profileInput({ origin = 'https://console.example.test', credentials = 'include', method = 'PATCH', unsafe = ['Authorization', 'Content-Type'], flag = false, status = 204, fields = {} } = {}) {
  const input = fixture(); input.request = { ...input.request, origin, method, credentials, unsafeHeaderNames: unsafe, useCorsPreflight: flag };
  const defaults = { 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true', 'Access-Control-Allow-Methods': 'PATCH', 'Access-Control-Allow-Headers': 'authorization, content-type' };
  input.profiles = [{ id: 'test', label: 'Test', reference: 'Retained record', status, headers: Object.entries({ ...defaults, ...fields }).filter(([, value]) => value !== null).map(([name, value]) => ({ name, value })) }];
  return input;
}
const evaluate = options => auditCors(profileInput(options), 'test');
const passed = result => result.status === 'matched';
const check = (result, rule) => result.checks.find(c => c.rule === rule);

test('fixture selects explicit pass, credential wildcard refusal, status refusal and withheld Unknown', () => {
  const input = fixture();
  assert.equal(corsPlan(input, 'explicit').status, 'complete');
  assert.equal(corsPlan(input, 'wildcard').status, 'failed');
  assert.equal(corsPlan(input, 'redirect').status, 'failed');
  assert.deepEqual(corsPlan(input, 'unknown'), {status:'unknown',analysis:null});
  assert.deepEqual(corsPlan(input, null), {status:'incomplete',analysis:null});
  assert.throws(() => corsPlan(input, 'unlisted')); assert.throws(() => auditCors(input, 'unknown'));
});
test('all 2xx statuses pass and every supported non-2xx status fails', () => {
  for (let status=100;status<=599;status++) assert.equal(passed(evaluate({status})),status>=200&&status<=299, String(status));
});
test('origin is exact; wildcard accepted only without include', () => {
  for (const credentials of ['omit','same-origin','include']) {
    assert.equal(passed(evaluate({credentials})), true);
    assert.equal(passed(evaluate({credentials,fields:{'Access-Control-Allow-Origin':'*'}})), credentials!=='include');
    for (const value of [null,'','https://console.example.test/','https://CONSOLE.example.test','https://console.example.test:443','https://other.example.test','null']) {
      assert.equal(check(evaluate({credentials,fields:{'Access-Control-Allow-Origin':value}}),'origin').status,'refusal', `${credentials} ${value}`);
    }
  }
});
test('opaque null origin is literal evidence, distinct from an absent header', () => {
  assert.equal(passed(evaluate({origin:'null'})),true);
  assert.equal(passed(evaluate({origin:'null',fields:{'Access-Control-Allow-Origin':null}})),false);
});
test('include requires exact lowercase true; other modes ignore credentials field', () => {
  for(const credentials of ['omit','same-origin','include']) for(const value of [null,'','true','True','TRUE','false','true, true']) {
    assert.equal(check(evaluate({credentials,fields:{'Access-Control-Allow-Credentials':value}}),'credentials').status, credentials!=='include'||value==='true'?'pass':'refusal');
  }
});
test('safelisted uppercase GET HEAD POST need no method permission; other methods are case-sensitive', () => {
  for(const method of ['GET','HEAD','POST']) for(const credentials of ['omit','include']) for(const value of [null,'','PUT']) assert.equal(passed(evaluate({method,credentials,fields:{'Access-Control-Allow-Methods':value}})),true);
  for(const method of ['PATCH','patch','post','get','DELETE']) {
    assert.equal(passed(evaluate({method,fields:{'Access-Control-Allow-Methods':method}})),true);
    assert.equal(passed(evaluate({method,fields:{'Access-Control-Allow-Methods':'PUT'}})),false);
  }
  assert.equal(passed(evaluate({method:'patch',fields:{'Access-Control-Allow-Methods':'PATCH'}})),false);
});
test('method wildcard is effective only without include; literal star method still matches', () => {
  for(const credentials of ['omit','same-origin','include']) assert.equal(passed(evaluate({credentials,fields:{'Access-Control-Allow-Methods':'*'}})),credentials!=='include');
  assert.equal(passed(evaluate({method:'*',fields:{'Access-Control-Allow-Methods':'*'}})),true);
});
test('missing ACAM falls back only when explicit preflight flag is set, not for present empty lists', () => {
  for(const flag of [false,true]) {
    const missing=evaluate({flag,fields:{'Access-Control-Allow-Methods':null}});
    assert.equal(passed(missing),flag);assert.equal(missing.parsed.methods.presence,'missing');assert.equal(missing.parsed.methodFallback,flag);
    for(const value of ['',',',', ,']) {
      const empty=evaluate({flag,fields:{'Access-Control-Allow-Methods':value}});
      assert.equal(passed(empty),false);assert.equal(empty.parsed.methods.presence,'present');assert.deepEqual(empty.parsed.methods.values,[]);assert.equal(empty.parsed.methodFallback,false);
    }
  }
});
test('header names and field names compare without ASCII case; methods do not', () => {
  const input=profileInput();input.profiles[0].headers=input.profiles[0].headers.map(h=>({name:h.name.toUpperCase(),value:h.name.endsWith('Headers')?'AUTHORIZATION, Content-TYPE':h.value}));
  assert.equal(passed(auditCors(input,'test')),true);
  const normalized=validateInput(input);assert.deepEqual(normalized.request.unsafeHeaderNames,['authorization','content-type']);
});
test('Authorization is never satisfied by wildcard alone even for omit', () => {
  for(const credentials of ['omit','same-origin','include']) {
    assert.equal(check(evaluate({credentials,fields:{'Access-Control-Allow-Headers':'*'}}),'header:authorization').status,'refusal');
    const mixed=evaluate({credentials,fields:{'Access-Control-Allow-Headers':'*, AUTHORIZATION'}});
    assert.equal(check(mixed,'header:authorization').status,'pass');assert.equal(passed(mixed),credentials!=='include');
  }
});
test('non-Authorization wildcard and explicit literal star header follow credentials mode', () => {
  for(const credentials of ['omit','same-origin','include']) {
    assert.equal(passed(evaluate({credentials,unsafe:['X-Request-ID'],fields:{'Access-Control-Allow-Headers':'*'}})),credentials!=='include');
    assert.equal(passed(evaluate({credentials,unsafe:['*'],fields:{'Access-Control-Allow-Headers':'*'}})),true);
  }
});
test('missing and empty allow headers accept no unsafe names but refuse a required name', () => {
  for(const value of [null,'',',,']) {
    assert.equal(passed(evaluate({unsafe:[],fields:{'Access-Control-Allow-Headers':value}})),true);
    assert.equal(passed(evaluate({unsafe:['X-Id'],fields:{'Access-Control-Allow-Headers':value}})),false);
  }
});
test('duplicate method/header fields append in order and preserve duplicate tokens', () => {
  const input=profileInput({fields:{'Access-Control-Allow-Methods':'GET','Access-Control-Allow-Headers':'Authorization'}});
  input.profiles[0].headers.push({name:'ACCESS-CONTROL-ALLOW-METHODS',value:'PATCH, PATCH'},{name:'access-control-allow-headers',value:', CONTENT-TYPE,,authorization,'});
  const result=auditCors(input,'test');assert.equal(passed(result),true);
  assert.deepEqual(result.parsed.methods.values,['GET','PATCH','PATCH']);assert.deepEqual(result.parsed.headers.values,['Authorization','CONTENT-TYPE','authorization']);
});
test('duplicate origin or credentials fields produce combined values that refuse include', () => {
  for(const field of ['Access-Control-Allow-Origin','Access-Control-Allow-Credentials']) {
    const input=profileInput();input.profiles[0].headers.push({...input.profiles[0].headers.find(h=>h.name===field)});
    assert.equal(passed(auditCors(input,'test')),false);
  }
});
test('malformed allow lists fail even if no method or header permission is needed', () => {
  for(const field of ['Access-Control-Allow-Methods','Access-Control-Allow-Headers']) for(const value of ['"PATCH"','PATCH;','PATCH GET','X/Name','X:Name','X@Name','[]','PATCH\tGET','a'.repeat(129)]) {
    const result=evaluate({method:'GET',unsafe:[],fields:{[field]:value}}); assert.equal(passed(result),false,value);
    assert.ok(result.diagnostics.some(d=>d.reason==='malformed_token_list'));
  }
});
test('reasonable empty list members are ignored; list member bounds refuse excess', () => {
  assert.equal(passed(evaluate({fields:{'Access-Control-Allow-Methods':',\tPATCH,,'}})),true);
  const result=evaluate({fields:{'Access-Control-Allow-Methods':','.repeat(LIMITS.listMembers)+'PATCH'}});
  assert.equal(passed(result),false);assert.ok(result.diagnostics.some(d=>d.reason==='list_member_bound'));
});
test('input canonicalizes names and profile order but preserves response values and field order', () => {
  const input=fixture(), before=structuredClone(input);input.request.unsafeHeaderNames.push('authorization');input.profiles.reverse();
  const normalized=validateInput(input);assert.deepEqual(normalized.request.unsafeHeaderNames,['authorization','content-type']);assert.equal(hash(normalized),hash(validateInput(before)));
  assert.deepEqual(input.request.unsafeHeaderNames,['Authorization','Content-Type','authorization']);
  assert.equal(auditCors(normalized,'explicit').policyHash,POLICY_HASH);
});
test('request origin must already be canonical ASCII; response variants remain diagnostics', () => {
  for(const origin of ['https://console.example.test/','https://CONSOLE.example.test','https://console.example.test:443','ftp://example.test','file://','null ','https://u:p@example.test','https://é.example','https://example.test?q=1']) assert.throws(()=>validateInput(profileInput({origin})));
  for(const origin of ['http://localhost:8080','https://[::1]:8443','https://xn--9ca.example','null']) assert.equal(passed(evaluate({origin})),true);
});
test('metadata, JSON, normalized ASCII field and bounds fail before selection', () => {
  for(const mutate of [
    i=>{i.request.unsafeHeaderNames=['bad name'];},i=>{i.request.unsafeHeaderNames=Array(33).fill('x');},i=>{i.request.origin+='\n';},i=>{i.request.method='PATCH\n';},
    i=>{i.request.credentials='Include';},i=>{i.request.useCorsPreflight=1;},i=>{i.profiles[0].status=600;},i=>{i.profiles[0].status=204.5;},
    i=>{i.profiles[0].headers[0].value=' true';},i=>{i.profiles[0].headers[0].value='true\t';},i=>{i.profiles[0].headers[0].value='x\r\ny';},i=>{i.profiles[0].headers[0].value='é';},
    i=>{i.profiles[0].headers[0].value='a'.repeat(1025);},i=>{i.profiles[0].headers[0].name='Bad:Name';},i=>{i.profiles[0].headers=Array(33).fill({name:'x',value:'y'});},
    i=>{i.profiles[1].id=i.profiles[0].id;},i=>{i.profiles[1].label=i.profiles[0].label.toUpperCase();},i=>{i.profiles[0].id='unknown';},i=>{i.profiles=[];},i=>{i.extra=true;},
  ]) {const input=fixture();mutate(input);assert.throws(()=>validateInput(input));}
  for(const text of ['{"a":1,"a":2}','{"a":-0}','{"a":1e0}','{"a":0.1}','{"a":9007199254740993}','{"a":"\\ud800"}']) assert.throws(()=>parseStrictJson(text));
});
test('request hashes bind all retained evidence; PingRoom payload excludes raw request and headers', () => {
  const input=fixture(), question=requestFor(input,CONFIG,'profile',id(1));
  assert.equal(question.responder_scope,'direct');assert.equal(question.target_user_id,CONFIG.participant.id);assert.equal(question.options.length,4);
  assert.equal(question.prompt.includes('console.example.test'),false);assert.equal(question.prompt.includes('Authorization'),false);
  const changed=fixture();changed.request.method='PUT';assert.notEqual(requestFor(changed,CONFIG,'profile',id(1)).data.input_hash,question.data.input_hash);
  assert.equal(question.data.policy_hash,POLICY_HASH);
});
