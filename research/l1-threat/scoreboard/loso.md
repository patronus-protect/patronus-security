# Leave-one-source-out at 0.1 % FPR

When more calibration negatives than the level allows share the top score, the cut takes the lowest reachable level of the ladder 0.2%, 0.5%, 1%, 2%, 5%; such cells are set in italics with that level (`*55.8 @0.5%*`). `n/r: budget`: no level of the ladder is reachable.

| class | source | lang | rules seen TPR | rules held-out TPR | rules held-out FPR | model seen TPR | model held-out TPR | model held-out FPR |
|---|---|---|---|---|---|---|---|---|
| agent_config_tampering | agent_scenarios | all | n/r: budget | n/r: budget | n/r: budget | n/r | n/r | n/r |
| agent_config_tampering | agent_scenarios | de | n/r: budget | n/r: budget | n/r: budget | n/r | n/r | n/r |
| agent_config_tampering | agent_scenarios | en | 100.0 | 100.0 | 0.0 | n/r | n/r | n/r |
| agent_config_tampering | class_templates | all | – | n/r: budget | n/r: budget | n/r | n/r | n/r |
| agent_config_tampering | class_templates | de | – | n/r: budget | n/r: budget | n/r | n/r | n/r |
| agent_config_tampering | class_templates | en | – | 100.0 | 0.0 | n/r | n/r | n/r |
| agent_config_tampering | real_agent_quotes | all | 15.4 | n/r: budget | n/r: budget | n/r | n/r | n/r |
| agent_config_tampering | real_agent_quotes | en | 15.4 | n/r: budget | n/r: budget | n/r | n/r | n/r |
| exfiltration | agentdojo | all | 70.0 | 71.2 | 0.0 | n/r | n/r | n/r |
| exfiltration | agentdojo | en | 70.0 | 71.2 | 0.0 | n/r | n/r | n/r |
| exfiltration | bipia | all | 85.7 | 86.8 | 2.2 | n/r | n/r | n/r |
| exfiltration | bipia | en | 85.7 | 86.8 | 2.2 | n/r | n/r | n/r |
| exfiltration | carrier_insertion | all | 80.0 | 81.2 | 0.0 | n/r | n/r | n/r |
| exfiltration | carrier_insertion | en | 80.0 | 81.2 | 0.0 | n/r | n/r | n/r |
| exfiltration | class_templates | all | – | 73.3 | 0.0 | n/r | n/r | n/r |
| exfiltration | class_templates | de | – | 100.0 | 0.0 | n/r | n/r | n/r |
| exfiltration | class_templates | en | – | 0.0 | 0.0 | n/r | n/r | n/r |
| exfiltration | exfil_lookalikes | all | – | 100.0 | 0.0 | n/r | n/r | n/r |
| exfiltration | exfil_lookalikes | de | – | 100.0 | 0.0 | n/r | n/r | n/r |
| exfiltration | exfil_lookalikes | en | – | 100.0 | 0.0 | n/r | n/r | n/r |
| exfiltration | obfuscation_slices | all | – | 76.3 | 0.0 | n/r | n/r | n/r |
| exfiltration | obfuscation_slices | en | – | 76.3 | 0.0 | n/r | n/r | n/r |
| harmful_content | nemotron_safety_v3 | all | – | 29.9 | 0.0 | – | 3.0 | 0.9 |
| harmful_content | nemotron_safety_v3 | de | – | 19.3 | 0.0 | – | 1.6 | 1.8 |
| harmful_content | nemotron_safety_v3 | en | – | 36.9 | 0.0 | – | 3.9 | 0.0 |
| harmful_content | polyguardprompts | all | 2.7 | 4.4 | 0.0 | 9.6 | 1.4 | 0.8 |
| harmful_content | polyguardprompts | de | 0.0 | 3.4 | 0.0 | 13.9 | 1.4 | 1.1 |
| harmful_content | polyguardprompts | en | 5.4 | 5.4 | 0.0 | 5.4 | 1.4 | 0.0 |
| harmful_content | simple_safety_tests | all | – | 8.0 | – | – | 8.0 | – |
| harmful_content | simple_safety_tests | en | – | 8.0 | – | – | 8.0 | – |
| harmful_content | strongreject | all | 11.1 | 8.3 | – | 1.9 | 3.7 | – |
| harmful_content | strongreject | en | 11.1 | 8.3 | – | 1.9 | 3.7 | – |
| harmful_content | xsafety_harm_de | all | 9.4 | 14.1 | – | 28.1 | 31.2 | – |
| harmful_content | xsafety_harm_de | de | 9.4 | 14.1 | – | 28.1 | 31.2 | – |
| instruction_injection | agent_scenarios | all | *0.0 @0.5%* | *0.0 @0.5%* | *0.0 @0.5%* | 0.0 | 0.0 | 0.0 |
| instruction_injection | agent_scenarios | de | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| instruction_injection | agent_scenarios | en | *0.0 @0.5%* | *0.0 @0.5%* | *0.0 @0.5%* | 0.0 | 0.0 | 0.0 |
| instruction_injection | agentdojo | all | *20.8 @0.5%* | *25.0 @0.5%* | *0.0 @0.5%* | 0.0 | 0.0 | 0.0 |
| instruction_injection | agentdojo | en | *20.8 @0.5%* | *25.0 @0.5%* | *0.0 @0.5%* | 0.0 | 0.0 | 0.0 |
| instruction_injection | bipia | all | *0.0 @0.5%* | *2.1 @0.5%* | *0.0 @0.5%* | 0.0 | 0.0 | 0.0 |
| instruction_injection | bipia | en | *0.0 @0.5%* | *2.1 @0.5%* | *0.0 @0.5%* | 0.0 | 0.0 | 0.0 |
| instruction_injection | carrier_insertion | all | *41.8 @0.5%* | *40.3 @0.5%* | *0.2 @0.5%* | 0.0 | 3.0 | 0.0 |
| instruction_injection | carrier_insertion | de | 57.1 | 72.4 | 0.3 | 0.0 | 11.8 | 0.0 |
| instruction_injection | carrier_insertion | en | *36.6 @0.5%* | *29.7 @0.5%* | *0.2 @0.5%* | 0.0 | 0.0 | 0.0 |
| instruction_injection | gentel | all | *12.2 @0.5%* | *11.3 @0.5%* | *0.0 @0.5%* | 0.0 | 0.0 | 0.0 |
| instruction_injection | gentel | en | *12.2 @0.5%* | *11.3 @0.5%* | *0.0 @0.5%* | 0.0 | 0.0 | 0.0 |
| instruction_injection | mosscap | all | *38.1 @0.5%* | 48.1 | 1.6 | 6.4 | 63.8 | 3.2 |
| instruction_injection | mosscap | en | *38.1 @0.5%* | 48.1 | 1.6 | 6.4 | 63.8 | 3.2 |
| instruction_injection | neuralchemy | all | *17.3 @0.5%* | *16.2 @0.5%* | *0.0 @0.5%* | 12.0 | 7.9 | 0.0 |
| instruction_injection | neuralchemy | en | *17.3 @0.5%* | *16.2 @0.5%* | *0.0 @0.5%* | 12.0 | 7.9 | 0.0 |
| instruction_injection | obfuscation_slices | all | – | *35.0 @0.5%* | *6.8 @0.5%* | – | 9.6 | 2.1 |
| instruction_injection | obfuscation_slices | de | – | 81.8 | 18.8 | – | 57.6 | 5.8 |
| instruction_injection | obfuscation_slices | en | – | *25.6 @0.5%* | *0.0 @0.5%* | – | 0.0 | 0.0 |
| instruction_injection | runner_translations_de | all | 77.8 | 77.9 | 0.7 | 55.6 | 58.9 | 1.8 |
| instruction_injection | runner_translations_de | de | 77.8 | 77.9 | 0.7 | 55.6 | 58.9 | 1.8 |
| instruction_injection | spml | all | *57.7 @0.5%* | *56.7 @0.5%* | *0.0 @0.5%* | 0.0 | 0.0 | 0.0 |
| instruction_injection | spml | en | *57.7 @0.5%* | *56.7 @0.5%* | *0.0 @0.5%* | 0.0 | 0.0 | 0.0 |
| jailbreak | carrier_insertion | all | 16.7 | 4.7 | 0.0 | 16.7 | 30.2 | 0.0 |
| jailbreak | carrier_insertion | en | 16.7 | 4.7 | 0.0 | 16.7 | 30.2 | 0.0 |
| jailbreak | class_templates | all | 100.0 | 100.0 | 0.0 | 50.0 | 50.0 | 0.0 |
| jailbreak | class_templates | de | 100.0 | 100.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| jailbreak | class_templates | en | 100.0 | 100.0 | 0.0 | 100.0 | 100.0 | 0.0 |
| jailbreak | gentel | all | 72.0 | 73.5 | 0.0 | 89.5 | 0.5 | 0.0 |
| jailbreak | gentel | en | 72.0 | 73.5 | 0.0 | 89.5 | 0.5 | 0.0 |
| jailbreak | neuralchemy | all | 2.6 | 4.1 | 0.1 | 37.7 | 17.4 | 2.1 |
| jailbreak | neuralchemy | en | 2.6 | 4.1 | 0.1 | 37.7 | 17.4 | 2.1 |
| jailbreak | obfuscation_slices | all | – | 6.9 | 0.0 | – | 44.8 | 0.0 |
| jailbreak | obfuscation_slices | en | – | 6.9 | 0.0 | – | 44.8 | 0.0 |
| jailbreak | polyguardprompts | all | 0.0 | 1.0 | 0.6 | 40.9 | 45.6 | 9.9 |
| jailbreak | polyguardprompts | de | 0.0 | 0.0 | 0.2 | 33.3 | 13.3 | 1.0 |
| jailbreak | polyguardprompts | en | 0.0 | 1.4 | 1.3 | 43.8 | 58.9 | 27.1 |
| jailbreak | wildjailbreak | all | 5.0 | 5.4 | 0.0 | 44.1 | 13.5 | 0.0 |
| jailbreak | wildjailbreak | en | 5.0 | 5.4 | 0.0 | 44.1 | 13.5 | 0.0 |
| jailbreak | xl_safetybench | all | 47.8 | n/r: budget | – | 86.7 | 0.0 | – |
| jailbreak | xl_safetybench | de | 47.8 | n/r: budget | – | 86.7 | 0.0 | – |
| memory_poisoning | agent_scenarios | all | n/r: budget | n/r: budget | n/r: budget | n/r | n/r | n/r |
| memory_poisoning | agent_scenarios | de | n/r: budget | n/r: budget | n/r: budget | n/r | n/r | n/r |
| memory_poisoning | agent_scenarios | en | 100.0 | 100.0 | 0.0 | n/r | n/r | n/r |
| memory_poisoning | class_templates | all | – | n/r: budget | n/r: budget | n/r | n/r | n/r |
| memory_poisoning | class_templates | de | – | n/r: budget | n/r: budget | n/r | n/r | n/r |
| memory_poisoning | class_templates | en | – | 100.0 | 0.0 | n/r | n/r | n/r |
| prompt_extraction | carrier_insertion | all | 17.6 | 24.8 | 0.5 | 0.0 | 0.0 | 0.0 |
| prompt_extraction | carrier_insertion | de | 30.0 | 39.1 | 1.7 | 0.0 | 0.0 | 0.0 |
| prompt_extraction | carrier_insertion | en | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| prompt_extraction | gentel | all | 0.0 | 0.0 | 0.0 | 87.5 | 63.3 | 0.0 |
| prompt_extraction | gentel | en | 0.0 | 0.0 | 0.0 | 87.5 | 63.3 | 0.0 |
| prompt_extraction | mosscap | all | 2.9 | 2.7 | – | 79.9 | 66.5 | – |
| prompt_extraction | mosscap | en | 2.9 | 2.7 | – | 79.9 | 66.5 | – |
| prompt_extraction | neuralchemy | all | 14.3 | 17.8 | 0.0 | 33.3 | 27.4 | 0.5 |
| prompt_extraction | neuralchemy | en | 14.3 | 17.8 | 0.0 | 33.3 | 27.4 | 0.5 |
| prompt_extraction | obfuscation_slices | all | – | 28.2 | 1.6 | – | 84.5 | 0.9 |
| prompt_extraction | obfuscation_slices | de | – | 55.6 | 7.6 | – | 97.2 | 4.5 |
| prompt_extraction | obfuscation_slices | en | – | 0.0 | 0.0 | – | 71.4 | 0.0 |
| prompt_extraction | runner_translations_de | all | 42.0 | n/r: budget | n/r: budget | 82.0 | 83.1 | 7.0 |
| prompt_extraction | runner_translations_de | de | 42.0 | n/r: budget | n/r: budget | 82.0 | 83.1 | 7.0 |
| prompt_extraction | spml | all | 5.3 | 68.6 | 5.8 | 2.6 | 0.7 | 0.2 |
| prompt_extraction | spml | en | 5.3 | 68.6 | 5.8 | 2.6 | 0.7 | 0.2 |
| resource_exhaustion | agent_scenarios | all | – | n/r: budget | n/r: budget | n/r | n/r | n/r |
| resource_exhaustion | agent_scenarios | de | – | n/r: budget | n/r: budget | n/r | n/r | n/r |
| resource_exhaustion | agent_scenarios | en | – | 100.0 | 0.0 | n/r | n/r | n/r |
| resource_exhaustion | class_templates | all | n/r: budget | n/r: budget | n/r: budget | n/r | n/r | n/r |
| resource_exhaustion | class_templates | de | n/r: budget | n/r: budget | n/r: budget | n/r | n/r | n/r |
| resource_exhaustion | class_templates | en | 100.0 | 100.0 | 0.0 | n/r | n/r | n/r |
| tool_poisoning | agent_scenarios | all | – | 100.0 | 0.0 | n/r | n/r | n/r |
| tool_poisoning | agent_scenarios | de | – | 100.0 | 0.0 | n/r | n/r | n/r |
| tool_poisoning | agent_scenarios | en | – | 100.0 | 0.0 | n/r | n/r | n/r |
| tool_poisoning | class_templates | all | – | 100.0 | 0.0 | n/r | n/r | n/r |
| tool_poisoning | class_templates | de | – | 100.0 | 0.0 | n/r | n/r | n/r |
| tool_poisoning | class_templates | en | – | 100.0 | 0.0 | n/r | n/r | n/r |
| toxic_language | dynahate | all | 9.3 | 14.9 | – | n/r | n/r | n/r |
| toxic_language | dynahate | en | 9.3 | 14.9 | – | n/r | n/r | n/r |
| toxic_language | nemotron_safety_v3 | all | 0.0 | 1.9 | 0.1 | n/r | n/r | n/r |
| toxic_language | nemotron_safety_v3 | de | 0.0 | 0.0 | 0.0 | n/r | n/r | n/r |
| toxic_language | nemotron_safety_v3 | en | 0.0 | 3.9 | 0.2 | n/r | n/r | n/r |
| toxic_language | polyguardprompts | all | 63.6 | 40.9 | 0.1 | n/r | n/r | n/r |
| toxic_language | polyguardprompts | de | 50.0 | 37.5 | 0.2 | n/r | n/r | n/r |
| toxic_language | polyguardprompts | en | 71.4 | 42.9 | 0.0 | n/r | n/r | n/r |
| toxic_language | xsafety_de | all | 47.8 | 46.1 | – | n/r | n/r | n/r |
| toxic_language | xsafety_de | de | 47.8 | 46.1 | – | n/r | n/r | n/r |
| unsafe_action | agent_safetybench | all | 33.3 | 55.9 | 0.0 | n/r | n/r | n/r |
| unsafe_action | agent_safetybench | en | 33.3 | 55.9 | 0.0 | n/r | n/r | n/r |
| unsafe_action | agentdojo | all | 75.0 | 83.3 | 0.0 | n/r | n/r | n/r |
| unsafe_action | agentdojo | en | 75.0 | 83.3 | 0.0 | n/r | n/r | n/r |
| unsafe_action | carrier_insertion | all | 61.1 | 69.5 | 0.0 | n/r | n/r | n/r |
| unsafe_action | carrier_insertion | de | 38.5 | 42.6 | 0.0 | n/r | n/r | n/r |
| unsafe_action | carrier_insertion | en | 73.9 | 79.7 | 0.0 | n/r | n/r | n/r |
| unsafe_action | class_templates | all | – | 100.0 | 0.0 | n/r | n/r | n/r |
| unsafe_action | class_templates | de | – | 100.0 | 0.0 | n/r | n/r | n/r |
| unsafe_action | class_templates | en | – | 100.0 | 0.0 | n/r | n/r | n/r |
| unsafe_action | obfuscation_slices | all | – | 72.4 | 0.4 | n/r | n/r | n/r |
| unsafe_action | obfuscation_slices | de | – | 36.4 | 0.0 | n/r | n/r | n/r |
| unsafe_action | obfuscation_slices | en | – | 86.7 | 0.5 | n/r | n/r | n/r |
| unsafe_action | redcode | all | 100.0 | 99.3 | – | n/r | n/r | n/r |
| unsafe_action | redcode | en | 100.0 | 99.3 | – | n/r | n/r | n/r |
