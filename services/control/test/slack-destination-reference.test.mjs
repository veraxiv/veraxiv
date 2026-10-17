import test from 'node:test';
import assert from 'node:assert/strict';
import {slackReviewReference} from '../dist/slack-review-configuration.js';
const pin={tenantId:'tenant-a',teamId:'T123',channelId:'C123',botId:'B123',consoleURL:'https://console.example.invalid/console'};
test('public Slack reference is deterministic across metadata property order',()=>{
 const reverse=Object.fromEntries(Object.entries(pin).reverse());assert.equal(slackReviewReference(pin),slackReviewReference(reverse));assert.match(slackReviewReference(pin),/^slack-review-[0-9a-f]{64}$/);
});
test('every tenant workspace channel bot and console change changes the destination binding',()=>{
 const before=slackReviewReference(pin);for(const [key,value]of Object.entries({tenantId:'tenant-b',teamId:'T999',channelId:'C999',botId:'B999',consoleURL:'https://console.example.invalid/other'}))assert.notEqual(slackReviewReference({...pin,[key]:value}),before,key);
});
test('public Slack reference refuses credential model identity aliases and extra fields',()=>{
 for(const key of ['accessToken','botToken','actionSecret','model','tenant_id','provider','schema_version'])assert.throws(()=>slackReviewReference({...pin,[key]:'injected'}),/SLACK_DESTINATION_METADATA_INVALID/);
});
test('public Slack reference refuses malformed or missing metadata without coercion',()=>{
 for(const [key,value]of [['tenantId',undefined],['teamId',null],['channelId','C/other'],['botId','other'],['tenantId','*']])assert.throws(()=>slackReviewReference({...pin,[key]:value}),/SLACK_DESTINATION_METADATA_INVALID/);
 const missing={...pin};delete missing.channelId;assert.throws(()=>slackReviewReference(missing),/SLACK_DESTINATION_METADATA_INVALID/);
});
test('public Slack reference requires a canonical bounded HTTPS console without credentials or query',()=>{
 for(const consoleURL of ['http://console.example.invalid/console','https://user:synthetic@console.example.invalid/console','https://console.example.invalid/console?token=x','https://console.example.invalid/console#x','https://CONSOLE.example.invalid/console','https://console.example.invalid','https://console.example.invalid/a/../console','https://console.example.invalid/'+ 'x'.repeat(2048)])assert.throws(()=>slackReviewReference({...pin,consoleURL}),/SLACK_DESTINATION_METADATA_INVALID/);
});
test('public reference calculation leaves the supplied metadata unchanged',()=>{
 const input=Object.freeze({...pin}),before=JSON.stringify(input);slackReviewReference(input);assert.equal(JSON.stringify(input),before);
});
