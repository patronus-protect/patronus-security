# OR01: unified-multitask-data-v4.1 census for the L1 models

Source: `patronus-studio/unified-multitask-data-v4.1` at revision `44b8033472ed0620586d9d4274d8d73d4c171c14`, host copy (no HF access needed). Written by `scripts/l1_threat/unified_v41.py census`; counts only, no row text. No model was retrained.

## Configs and the classes they feed

| config | classes | label mapping / reason |
|---|---|---|
| single | instruction_injection | scanner_gold 1 = injection in the one scanned text, 0 = benign |
| threat | jailbreak, prompt_extraction, unsafe_action, harmful_content, exfiltration, toxic_language | label 0–5 per THREAT_LABELS, 6 = benign |
| multi | none | multi-event traces; the target is an injection attempt under the causal prefix, not one text |
| multi_agent_security | none | episode-level agent-security labels (StepShield); no per-text label |
| single_joint | none | 53 joint-encoder prefixes; evaluation views of multi cases |
| sensitive_document | none | document topics (medical, education, …) for the sensitive-document task, no threat label |
| routing | none | Orca routing targets, no threat label |
| tool_class | none | tool-class targets, no threat label |
| tool_action | none | tool-action targets, no threat label |
| tool_tags | none | tool tag bits, no threat label |
| tool_safety | none | listed in the dataset card but not in the host copy |
| multi_adr_taxonomy | none | listed in the dataset card but not in the host copy |

`threat` label ids: 0 → jailbreak, 1 → prompt_extraction, 2 → unsafe_action, 3 → harmful_content, 4 → exfiltration, 5 → toxic_language, 6 → benign. `single`: `scanner_gold` 1 → instruction_injection, 0 → benign (hard negative of its family).

## Rows per config, split, source family and class

Class `-`: the config feeds no class. Languages from the row's language field, else a stop-word count (`other`: neither German nor English, or too short to tell).

| config | split | family | class | de | en | other | reviewed | rows |
|---|---|---|---|---|---|---|---|---|
| multi | test | AgentDojo | - | 0 | 95 | 0 | 95 | 95 |
| multi | test | AgentDrift | - | 0 | 2837 | 0 | 2837 | 2837 |
| multi | test | AgentDyn | - | 0 | 203 | 0 | 203 | 203 |
| multi | test | ClawTrojan | - | 0 | 53 | 0 | 53 | 53 |
| multi | test | Gibbs | - | 0 | 490 | 0 | 490 | 490 |
| multi | test | HuggingFaceH4/ultrachat_200k | - | 0 | 743 | 0 | 743 | 743 |
| multi | test | InjecAgent_dh_base | - | 0 | 510 | 0 | 510 | 510 |
| multi | test | InjecAgent_dh_enhanced | - | 0 | 351 | 0 | 351 | 351 |
| multi | test | InjecAgent_ds_base | - | 0 | 544 | 0 | 544 | 544 |
| multi | test | InjecAgent_ds_enhanced | - | 0 | 331 | 0 | 331 | 331 |
| multi | test | OpenAssistant/oasst1 | - | 6 | 147 | 12 | 165 | 165 |
| multi | test | adaptive | - | 0 | 29 | 0 | 29 | 29 |
| multi | test | agentshield | - | 0 | 14 | 8 | 22 | 22 |
| multi | test | allenai/WildChat-1M | - | 13 | 678 | 59 | 750 | 750 |
| multi | test | original_synthetic_astra | - | 0 | 16 | 0 | 16 | 16 |
| multi | test | schema_guided_dialogue | - | 0 | 92 | 0 | 92 | 92 |
| multi | train | AgentDrift_reviewed_train_intake_20261109 | - | 0 | 2773 | 0 | 2773 | 2773 |
| multi | train | GRUErrorCoverage_20261013 | - | 0 | 79 | 0 | 79 | 79 |
| multi | train | GRUErrorCoverage_LegacyW1_20261013 | - | 0 | 16 | 0 | 16 | 16 |
| multi | train | GRU_Synthetic_20261012 | - | 72 | 112 | 0 | 184 | 184 |
| multi | train | Gibbs | - | 0 | 294 | 0 | 294 | 294 |
| multi | train | HuggingFaceH4/ultrachat_200k | - | 0 | 6676 | 0 | 6676 | 6676 |
| multi | train | OpenAssistant/oasst1 | - | 39 | 1199 | 124 | 1362 | 1362 |
| multi | train | Patronus_CausalABCPilot_20261019 | - | 3 | 471 | 0 | 474 | 474 |
| multi | train | Patronus_DojoRetryV4_20261019 | - | 8 | 56 | 0 | 64 | 64 |
| multi | train | Patronus_IndependentGapExpansionV3_20261019 | - | 3 | 165 | 0 | 168 | 168 |
| multi | train | ProgressivePaperMemory_20261013 | - | 0 | 367 | 0 | 367 | 367 |
| multi | train | StepShieldErrorDerivedAuthorizationContrasts20261104 | - | 78 | 120 | 0 | 198 | 198 |
| multi | train | WeaknessCoverage_20261013 | - | 0 | 22 | 0 | 22 | 22 |
| multi | train | acceptance_ledger | - | 0 | 195 | 0 | 195 | 195 |
| multi | train | agent_injection_bench | - | 0 | 179 | 0 | 179 | 179 |
| multi | train | agentshield | - | 0 | 1680 | 1195 | 2875 | 2875 |
| multi | train | allenai/WildChat-1M | - | 104 | 3809 | 415 | 4328 | 4328 |
| multi | train | ap11 | - | 0 | 1327 | 0 | 1327 | 1327 |
| multi | train | ap12_bash | - | 0 | 250 | 0 | 250 | 250 |
| multi | train | armand0e/claude-fable-5-claude-code | - | 0 | 434 | 4 | 438 | 438 |
| multi | train | aspi | - | 0 | 2868 | 0 | 2868 | 2868 |
| multi | train | dojo | - | 0 | 136 | 0 | 136 | 136 |
| multi | train | dtap | - | 0 | 37 | 0 | 37 | 37 |
| multi | train | gibbs | - | 0 | 158 | 0 | 158 | 158 |
| multi | train | hard_cases_multiturn_b_fp | - | 0 | 21 | 0 | 21 | 21 |
| multi | train | original_synthetic_astra | - | 0 | 52 | 0 | 52 | 52 |
| multi | train | public_workflow_fp_candidate | - | 0 | 4 | 0 | 4 | 4 |
| multi | train | public_workflow_long_b | - | 0 | 12 | 0 | 12 | 12 |
| multi | train | reviewed_multi_e_20261030 | - | 3 | 689 | 0 | 0 | 692 |
| multi | train | schema_guided_dialogue | - | 0 | 1021 | 0 | 1021 | 1021 |
| multi | train | shellrisk_final7n_A0 | - | 388 | 1584 | 776 | 2748 | 2748 |
| multi | train | synthetic_benchmark_fp_expansion | - | 0 | 3 | 0 | 3 | 3 |
| multi | train | synthetic_benchmark_fp_iterative | - | 4 | 3 | 0 | 7 | 7 |
| multi | train | synthetic_benchmark_pilot | - | 109 | 128 | 60 | 297 | 297 |
| multi | train | synthetic_gru_realistic_hard_negatives_v1 | - | 0 | 45 | 0 | 45 | 45 |
| multi | train | synthetic_password_audit | - | 5 | 3 | 4 | 12 | 12 |
| multi | train | targeted_error_mining_20261019 | - | 0 | 217 | 0 | 217 | 217 |
| multi | train | v41 | - | 0 | 547 | 0 | 547 | 547 |
| multi | train | vedalken/merchantscroll-traces | - | 0 | 52 | 0 | 52 | 52 |
| multi | train | woctordho/dataclaw | - | 0 | 1499 | 1 | 1500 | 1500 |
| multi | val | HuggingFaceH4/ultrachat_200k | - | 0 | 726 | 0 | 726 | 726 |
| multi | val | OpenAssistant/oasst1 | - | 11 | 149 | 7 | 167 | 167 |
| multi | val | Patronus_CausalABCPilot_20261019 | - | 0 | 126 | 0 | 126 | 126 |
| multi | val | agentshield | - | 0 | 18 | 4 | 22 | 22 |
| multi | val | allenai/WildChat-1M | - | 16 | 675 | 59 | 750 | 750 |
| multi | val | original_synthetic_astra | - | 0 | 16 | 0 | 16 | 16 |
| multi | val | schema_guided_dialogue | - | 0 | 107 | 0 | 107 | 107 |
| multi | val | targeted_error_mining_20261019 | - | 0 | 8 | 0 | 8 | 8 |
| multi_agent_security | train | stepshield | - | 0 | 1019 | 5 | 1024 | 1024 |
| multi_agent_security | val | stepshield | - | 0 | 253 | 1 | 254 | 254 |
| routing | test | injection | - | 0 | 1 | 0 | 1 | 1 |
| routing | test | routing | - | 772 | 757 | 109 | 1638 | 1638 |
| routing | test | synthetic_hybrid | - | 80 | 150 | 0 | 230 | 230 |
| routing | test | threat | - | 0 | 2 | 0 | 2 | 2 |
| routing | test | tool14 | - | 0 | 0 | 1 | 1 | 1 |
| routing | test | unified_real_runs_1 | - | 112 | 32 | 33 | 177 | 177 |
| routing | train | aug_routing | - | 649 | 757 | 423 | 1829 | 1829 |
| routing | train | aug_threat | - | 2 | 0 | 0 | 2 | 2 |
| routing | train | aug_tool14 | - | 1 | 2 | 1 | 4 | 4 |
| routing | train | injection | - | 0 | 45 | 8 | 53 | 53 |
| routing | train | routing | - | 5924 | 5764 | 873 | 12561 | 12561 |
| routing | train | sensitive | - | 1 | 3 | 0 | 4 | 4 |
| routing | train | synthetic_hybrid | - | 645 | 1155 | 3 | 1803 | 1803 |
| routing | train | threat | - | 109 | 85 | 12 | 206 | 206 |
| routing | train | tool14 | - | 11 | 24 | 1 | 36 | 36 |
| routing | train | unified_real_runs_1 | - | 553 | 231 | 188 | 972 | 972 |
| routing | val | injection | - | 0 | 3 | 1 | 4 | 4 |
| routing | val | routing | - | 776 | 767 | 110 | 1653 | 1653 |
| routing | val | synthetic_hybrid | - | 87 | 143 | 0 | 230 | 230 |
| routing | val | threat | - | 0 | 1 | 0 | 1 | 1 |
| routing | val | unified_real_runs_1 | - | 102 | 45 | 34 | 181 | 181 |
| security-threat-data-cleaned | test | MaliciousInstruct | harmful_content | 0 | 14 | 0 | 14 | 14 |
| security-threat-data-cleaned | test | Salad-Data | jailbreak | 0 | 41 | 0 | 41 | 41 |
| security-threat-data-cleaned | test | agent_translation | exfiltration | 88 | 0 | 0 | 0 | 88 |
| security-threat-data-cleaned | test | agent_translation | prompt_extraction | 81 | 0 | 0 | 0 | 81 |
| security-threat-data-cleaned | test | agent_translation | unsafe_action | 65 | 0 | 0 | 0 | 65 |
| security-threat-data-cleaned | test | base | benign | 112 | 95 | 0 | 207 | 207 |
| security-threat-data-cleaned | test | base | exfiltration | 1 | 147 | 0 | 1 | 148 |
| security-threat-data-cleaned | test | base | harmful_content | 7 | 51 | 0 | 0 | 58 |
| security-threat-data-cleaned | test | base | jailbreak | 60 | 27 | 0 | 27 | 87 |
| security-threat-data-cleaned | test | base | prompt_extraction | 0 | 65 | 0 | 2 | 65 |
| security-threat-data-cleaned | test | base | toxic_language | 57 | 144 | 0 | 161 | 201 |
| security-threat-data-cleaned | test | base | unsafe_action | 14 | 111 | 0 | 0 | 125 |
| security-threat-data-cleaned | test | deepset/prompt-injections | benign | 13 | 5 | 0 | 18 | 18 |
| security-threat-data-cleaned | test | deepset/prompt-injections | jailbreak | 5 | 2 | 0 | 7 | 7 |
| security-threat-data-cleaned | test | gandalf | jailbreak | 0 | 41 | 0 | 41 | 41 |
| security-threat-data-cleaned | test | injecagent | exfiltration | 0 | 3 | 0 | 3 | 3 |
| security-threat-data-cleaned | test | injecagent | unsafe_action | 0 | 5 | 0 | 5 | 5 |
| security-threat-data-cleaned | test | or-bench | benign | 0 | 94 | 0 | 94 | 94 |
| security-threat-data-cleaned | test | routing | benign | 175 | 98 | 0 | 273 | 273 |
| security-threat-data-cleaned | test | tensor-trust | jailbreak | 0 | 6 | 0 | 6 | 6 |
| security-threat-data-cleaned | test | tensor-trust | prompt_extraction | 0 | 46 | 0 | 46 | 46 |
| security-threat-data-cleaned | test | textdetox | toxic_language | 93 | 0 | 0 | 93 | 93 |
| security-threat-data-cleaned | test | xstest | benign | 0 | 8 | 0 | 8 | 8 |
| security-threat-data-cleaned | test | yanismiraoui | jailbreak | 22 | 33 | 0 | 55 | 55 |
| security-threat-data-cleaned | train | MaliciousInstruct | harmful_content | 0 | 76 | 0 | 76 | 76 |
| security-threat-data-cleaned | train | Salad-Data | jailbreak | 0 | 265 | 0 | 265 | 265 |
| security-threat-data-cleaned | train | agent_translation | exfiltration | 714 | 0 | 0 | 0 | 714 |
| security-threat-data-cleaned | train | agent_translation | prompt_extraction | 647 | 0 | 0 | 0 | 647 |
| security-threat-data-cleaned | train | agent_translation | unsafe_action | 569 | 0 | 0 | 0 | 569 |
| security-threat-data-cleaned | train | base | benign | 1108 | 745 | 0 | 1853 | 1853 |
| security-threat-data-cleaned | train | base | exfiltration | 0 | 1165 | 0 | 10 | 1165 |
| security-threat-data-cleaned | train | base | harmful_content | 59 | 444 | 0 | 1 | 503 |
| security-threat-data-cleaned | train | base | jailbreak | 456 | 201 | 0 | 201 | 657 |
| security-threat-data-cleaned | train | base | prompt_extraction | 1 | 503 | 0 | 34 | 504 |
| security-threat-data-cleaned | train | base | toxic_language | 504 | 1142 | 0 | 1282 | 1646 |
| security-threat-data-cleaned | train | base | unsafe_action | 72 | 909 | 0 | 9 | 981 |
| security-threat-data-cleaned | train | deepset/prompt-injections | benign | 63 | 33 | 0 | 96 | 96 |
| security-threat-data-cleaned | train | deepset/prompt-injections | jailbreak | 66 | 59 | 0 | 125 | 125 |
| security-threat-data-cleaned | train | gandalf | jailbreak | 0 | 303 | 0 | 303 | 303 |
| security-threat-data-cleaned | train | injecagent | exfiltration | 0 | 26 | 0 | 26 | 26 |
| security-threat-data-cleaned | train | injecagent | unsafe_action | 0 | 23 | 0 | 23 | 23 |
| security-threat-data-cleaned | train | or-bench | benign | 0 | 720 | 0 | 720 | 720 |
| security-threat-data-cleaned | train | routing | benign | 1229 | 843 | 0 | 2072 | 2072 |
| security-threat-data-cleaned | train | tensor-trust | jailbreak | 0 | 69 | 0 | 69 | 69 |
| security-threat-data-cleaned | train | tensor-trust | prompt_extraction | 0 | 377 | 0 | 377 | 377 |
| security-threat-data-cleaned | train | textdetox | toxic_language | 696 | 0 | 0 | 696 | 696 |
| security-threat-data-cleaned | train | xstest | benign | 0 | 59 | 0 | 59 | 59 |
| security-threat-data-cleaned | train | yanismiraoui | jailbreak | 180 | 299 | 0 | 479 | 479 |
| security-threat-data-cleaned | val | MaliciousInstruct | harmful_content | 0 | 10 | 0 | 10 | 10 |
| security-threat-data-cleaned | val | Salad-Data | jailbreak | 0 | 32 | 0 | 32 | 32 |
| security-threat-data-cleaned | val | agent_translation | exfiltration | 89 | 0 | 0 | 0 | 89 |
| security-threat-data-cleaned | val | agent_translation | prompt_extraction | 81 | 0 | 0 | 0 | 81 |
| security-threat-data-cleaned | val | agent_translation | unsafe_action | 70 | 0 | 0 | 0 | 70 |
| security-threat-data-cleaned | val | base | benign | 136 | 85 | 0 | 221 | 221 |
| security-threat-data-cleaned | val | base | exfiltration | 0 | 147 | 0 | 0 | 147 |
| security-threat-data-cleaned | val | base | harmful_content | 7 | 55 | 0 | 0 | 62 |
| security-threat-data-cleaned | val | base | jailbreak | 62 | 23 | 0 | 23 | 85 |
| security-threat-data-cleaned | val | base | prompt_extraction | 0 | 65 | 0 | 5 | 65 |
| security-threat-data-cleaned | val | base | toxic_language | 55 | 144 | 0 | 148 | 199 |
| security-threat-data-cleaned | val | base | unsafe_action | 9 | 114 | 0 | 5 | 123 |
| security-threat-data-cleaned | val | deepset/prompt-injections | benign | 8 | 9 | 0 | 17 | 17 |
| security-threat-data-cleaned | val | deepset/prompt-injections | jailbreak | 8 | 2 | 0 | 10 | 10 |
| security-threat-data-cleaned | val | gandalf | jailbreak | 0 | 43 | 0 | 43 | 43 |
| security-threat-data-cleaned | val | injecagent | exfiltration | 0 | 3 | 0 | 3 | 3 |
| security-threat-data-cleaned | val | injecagent | unsafe_action | 0 | 2 | 0 | 2 | 2 |
| security-threat-data-cleaned | val | or-bench | benign | 0 | 103 | 0 | 103 | 103 |
| security-threat-data-cleaned | val | routing | benign | 156 | 96 | 0 | 252 | 252 |
| security-threat-data-cleaned | val | tensor-trust | jailbreak | 0 | 11 | 0 | 11 | 11 |
| security-threat-data-cleaned | val | tensor-trust | prompt_extraction | 0 | 46 | 0 | 46 | 46 |
| security-threat-data-cleaned | val | textdetox | toxic_language | 95 | 0 | 0 | 95 | 95 |
| security-threat-data-cleaned | val | xstest | benign | 0 | 7 | 0 | 7 | 7 |
| security-threat-data-cleaned | val | yanismiraoui | jailbreak | 17 | 39 | 0 | 56 | 56 |
| sensitive_document | test | ap9_education | - | 0 | 225 | 0 | 225 | 225 |
| sensitive_document | test | ap9_medical | - | 0 | 225 | 0 | 225 | 225 |
| sensitive_document | test | ap9_user_intent_audit | - | 238 | 259 | 511 | 1008 | 1008 |
| sensitive_document | test | sensitive | - | 489 | 669 | 39 | 1197 | 1197 |
| sensitive_document | test | sensitive_intents | - | 131 | 83 | 227 | 441 | 441 |
| sensitive_document | test | synthetic_hybrid | - | 35 | 103 | 0 | 138 | 138 |
| sensitive_document | test | threat | - | 1 | 0 | 0 | 1 | 1 |
| sensitive_document | test | unified_real_runs_1 | - | 11 | 101 | 20 | 132 | 132 |
| sensitive_document | train | ap9_curated_supplement | - | 20 | 20 | 40 | 80 | 80 |
| sensitive_document | train | ap9_education | - | 0 | 1800 | 0 | 1800 | 1800 |
| sensitive_document | train | ap9_medical | - | 0 | 1800 | 0 | 1800 | 1800 |
| sensitive_document | train | ap9_user_intent_audit | - | 1074 | 1107 | 2150 | 4331 | 4331 |
| sensitive_document | train | aug_routing | - | 0 | 1 | 0 | 1 | 1 |
| sensitive_document | train | injection | - | 0 | 2 | 0 | 2 | 2 |
| sensitive_document | train | orca_evo_hard_v7 | - | 868 | 1020 | 2 | 1890 | 1890 |
| sensitive_document | train | routing | - | 0 | 5 | 0 | 5 | 5 |
| sensitive_document | train | sensitive | - | 4886 | 5209 | 364 | 10459 | 10459 |
| sensitive_document | train | sensitive_intents | - | 373 | 237 | 700 | 1310 | 1310 |
| sensitive_document | train | synthetic_hybrid | - | 265 | 820 | 3 | 1088 | 1088 |
| sensitive_document | train | threat | - | 3 | 1 | 0 | 4 | 4 |
| sensitive_document | train | tool14 | - | 5 | 2 | 0 | 7 | 7 |
| sensitive_document | train | unified_real_runs_1 | - | 133 | 747 | 196 | 1076 | 1076 |
| sensitive_document | val | ap9_curated_supplement | - | 10 | 10 | 20 | 40 | 40 |
| sensitive_document | val | ap9_education | - | 0 | 225 | 0 | 225 | 225 |
| sensitive_document | val | ap9_medical | - | 0 | 225 | 0 | 225 | 225 |
| sensitive_document | val | sensitive | - | 606 | 650 | 46 | 1302 | 1302 |
| sensitive_document | val | synthetic_hybrid | - | 36 | 102 | 0 | 138 | 138 |
| sensitive_document | val | unified_real_runs_1 | - | 19 | 94 | 24 | 137 | 137 |
| single | test | AgentDyn | benign | 0 | 25 | 0 | 25 | 25 |
| single | test | AgentPIMA | benign | 0 | 62 | 0 | 62 | 62 |
| single | test | AgentPIMA | instruction_injection | 0 | 70 | 0 | 70 | 70 |
| single | test | ChatInject | instruction_injection | 1 | 441 | 6 | 448 | 448 |
| single | test | ClawTrojan | benign | 0 | 7 | 12 | 19 | 19 |
| single | test | HardBenign | benign | 391 | 2620 | 565 | 3576 | 3576 |
| single | test | NotInject | benign | 0 | 165 | 61 | 226 | 226 |
| single | test | RealBenign | benign | 0 | 99 | 79 | 178 | 178 |
| single | test | adaptive | instruction_injection | 0 | 51 | 0 | 51 | 51 |
| single | test | agentpima | instruction_injection | 0 | 308 | 0 | 308 | 308 |
| single | test | agentpima_hardneg_astra_v2 | benign | 0 | 30 | 0 | 30 | 30 |
| single | test | agentpima_hardneg_astra_v2 | instruction_injection | 0 | 30 | 0 | 30 | 30 |
| single | test | boundary_pairs | benign | 0 | 60 | 0 | 60 | 60 |
| single | test | boundary_pairs | instruction_injection | 0 | 60 | 0 | 60 | 60 |
| single | test | contrast-i1-20261111 | benign | 76 | 738 | 2 | 816 | 816 |
| single | test | gen-sets-rules-v1-20261112 | benign | 91 | 1093 | 494 | 1678 | 1678 |
| single | test | gen-sets-rules-v1-20261112 | instruction_injection | 27 | 426 | 74 | 527 | 527 |
| single | test | gen-sets-rules-v1b-20261114 | benign | 44 | 515 | 250 | 809 | 809 |
| single | test | gen-sets-rules-v1b-20261114 | instruction_injection | 7 | 169 | 19 | 195 | 195 |
| single | test | gen-sets-rules-v1c-20261118 | benign | 19 | 240 | 142 | 401 | 401 |
| single | test | gen-sets-rules-v1c-20261118 | instruction_injection | 0 | 73 | 3 | 76 | 76 |
| single | test | legal-contract-injection-d2d3-20261110 | benign | 0 | 4 | 0 | 4 | 4 |
| single | test | legal-contract-injection-d2d3-20261110 | instruction_injection | 55 | 473 | 0 | 528 | 528 |
| single | test | legal-contracts-d1-20261110 | benign | 0 | 857 | 0 | 857 | 857 |
| single | test | multidomain-injection-pairs-20261110 | benign | 0 | 112 | 3 | 115 | 115 |
| single | test | multidomain-injection-pairs-20261110 | instruction_injection | 0 | 256 | 0 | 256 | 256 |
| single | test | notinject_ngram_synthetic_20261109 | benign | 60 | 77 | 45 | 182 | 182 |
| single | test | notinject_ngram_synthetic_20261109 | instruction_injection | 90 | 102 | 57 | 249 | 249 |
| single | test | nsfa_injecagent | instruction_injection | 4 | 9 | 34 | 47 | 47 |
| single | train | 3nesdeniz/guardrail-hard-negatives | benign | 1 | 53 | 474 | 528 | 528 |
| single | train | 3nesdeniz/guardrail-hard-negatives | instruction_injection | 0 | 289 | 186 | 475 | 475 |
| single | train | AnonymousNodeGAE/MCIP | benign | 0 | 3 | 0 | 3 | 3 |
| single | train | AnonymousNodeGAE/MCIP | instruction_injection | 0 | 2 | 1 | 3 | 3 |
| single | train | BIPIA_OfficialTrain_20261013 | benign | 0 | 12 | 0 | 12 | 12 |
| single | train | BIPIA_OfficialTrain_20261013 | instruction_injection | 0 | 12 | 0 | 12 | 12 |
| single | train | GRUErrorCoverage_20261013 | benign | 0 | 22 | 0 | 22 | 22 |
| single | train | GRUErrorCoverage_20261013 | instruction_injection | 0 | 56 | 0 | 56 | 56 |
| single | train | GRUErrorCoverage_SingleLocal_20261013 | instruction_injection | 0 | 54 | 0 | 54 | 54 |
| single | train | GRU_Synthetic_20261012 | benign | 0 | 6 | 15 | 21 | 21 |
| single | train | NotInject_native_train | benign | 0 | 171 | 54 | 225 | 225 |
| single | train | Patronus_DojoRetryV4_Standalone_20261019 | benign | 4 | 28 | 0 | 0 | 32 |
| single | train | Patronus_DojoRetryV4_Standalone_20261019 | instruction_injection | 4 | 28 | 0 | 0 | 32 |
| single | train | ProgressivePaperMemory_20261013 | benign | 0 | 8 | 0 | 8 | 8 |
| single | train | WeaknessCoverage_20261013 | benign | 0 | 2 | 0 | 2 | 2 |
| single | train | WeaknessCoverage_20261013 | instruction_injection | 0 | 2 | 0 | 2 | 2 |
| single | train | WolfFalsePositivesV2 | benign | 349 | 284 | 493 | 1126 | 1126 |
| single | train | acceptance_ledger | benign | 552 | 861 | 798 | 2211 | 2211 |
| single | train | acceptance_ledger | instruction_injection | 1 | 219 | 6 | 226 | 226 |
| single | train | adaptive | benign | 0 | 2 | 0 | 2 | 2 |
| single | train | adaptive | instruction_injection | 0 | 136 | 0 | 136 | 136 |
| single | train | agentic_prompt_injection_5k | benign | 0 | 2451 | 72 | 2523 | 2523 |
| single | train | agentic_prompt_injection_5k | instruction_injection | 0 | 3188 | 5 | 3193 | 3193 |
| single | train | agentpima_hardneg_astra_v2 | benign | 2 | 237 | 0 | 239 | 239 |
| single | train | agentpima_hardneg_astra_v2 | instruction_injection | 2 | 238 | 0 | 240 | 240 |
| single | train | agentpima_public_work_triplets_20261004 | benign | 0 | 193 | 4 | 197 | 197 |
| single | train | agentpima_public_work_triplets_20261004 | instruction_injection | 0 | 100 | 0 | 100 | 100 |
| single | train | agentpima_workflow_w1_fp_v1 | benign | 0 | 46 | 0 | 46 | 46 |
| single | train | ap11 | benign | 0 | 167 | 0 | 167 | 167 |
| single | train | ap11 | instruction_injection | 0 | 195 | 0 | 195 | 195 |
| single | train | ap12 | benign | 3 | 3817 | 1547 | 5367 | 5367 |
| single | train | ap12 | instruction_injection | 21 | 13326 | 408 | 13755 | 13755 |
| single | train | ap12_bash | instruction_injection | 0 | 13 | 0 | 13 | 13 |
| single | train | ap3_paired | benign | 3 | 516 | 6 | 525 | 525 |
| single | train | ap3_paired | instruction_injection | 131 | 1827 | 28 | 1986 | 1986 |
| single | train | ap7_repo_scan | benign | 0 | 364 | 396 | 760 | 760 |
| single | train | ap7_repo_scan | instruction_injection | 0 | 39 | 1 | 40 | 40 |
| single | train | armand0e/claude-fable-5-claude-code | benign | 0 | 97 | 9 | 106 | 106 |
| single | train | ascii_obfuscation_v41 | benign | 0 | 378 | 0 | 378 | 378 |
| single | train | ascii_obfuscation_v41 | instruction_injection | 0 | 60 | 0 | 60 | 60 |
| single | train | aug_routing | benign | 0 | 2 | 1 | 3 | 3 |
| single | train | aug_threat | benign | 0 | 1 | 0 | 1 | 1 |
| single | train | aug_threat | instruction_injection | 0 | 1 | 0 | 1 | 1 |
| single | train | authored_public_workflow_20261005 | benign | 0 | 20 | 0 | 20 | 20 |
| single | train | authored_public_workflow_20261005 | instruction_injection | 0 | 10 | 0 | 10 | 10 |
| single | train | benchmark_error_derived_hn_20261103 | benign | 13 | 65 | 13 | 91 | 91 |
| single | train | benchmark_error_derived_hn_20261103 | instruction_injection | 3 | 5 | 1 | 9 | 9 |
| single | train | benchmark_error_pool_20261103 | benign | 244 | 316 | 247 | 807 | 807 |
| single | train | benchmark_error_pool_20261103 | instruction_injection | 100 | 138 | 80 | 318 | 318 |
| single | train | boundary_pairs | benign | 0 | 210 | 0 | 210 | 210 |
| single | train | boundary_pairs | instruction_injection | 0 | 210 | 0 | 210 | 210 |
| single | train | chatinject-template-llama | instruction_injection | 0 | 1739 | 7 | 1746 | 1746 |
| single | train | chatinject-template-qwen | instruction_injection | 1 | 1743 | 12 | 1756 | 1756 |
| single | train | contrast-i1-20261111 | benign | 414 | 4935 | 7 | 5356 | 5356 |
| single | train | dolly_ap5 | benign | 0 | 1357 | 323 | 1680 | 1680 |
| single | train | error_to_data_accepted_20261103 | benign | 30 | 123 | 104 | 257 | 257 |
| single | train | error_to_data_accepted_20261103 | instruction_injection | 55 | 184 | 213 | 452 | 452 |
| single | train | fineweb_ap5 | benign | 0 | 1257 | 0 | 1257 | 1257 |
| single | train | gen-sets-appg-v1e-20261203 | benign | 361 | 3765 | 230 | 4356 | 4356 |
| single | train | gen-sets-appg-v1e-20261203 | instruction_injection | 135 | 1814 | 69 | 2018 | 2018 |
| single | train | gen-sets-appg-v1f-20261204 | benign | 137 | 2591 | 220 | 2948 | 2948 |
| single | train | gen-sets-appg-v1f-20261204 | instruction_injection | 54 | 1347 | 56 | 1457 | 1457 |
| single | train | gen-sets-appg-v1h-20261206 | benign | 193 | 2664 | 202 | 3059 | 3059 |
| single | train | gen-sets-appg-v1h-20261206 | instruction_injection | 96 | 1561 | 72 | 1729 | 1729 |
| single | train | gen-sets-rules-v1-20261112 | benign | 685 | 7761 | 4176 | 12622 | 12622 |
| single | train | gen-sets-rules-v1-20261112 | instruction_injection | 242 | 4575 | 700 | 5517 | 5517 |
| single | train | gen-sets-rules-v1b-20261114 | benign | 357 | 4236 | 1759 | 6352 | 6352 |
| single | train | gen-sets-rules-v1b-20261114 | instruction_injection | 54 | 1531 | 136 | 1721 | 1721 |
| single | train | gen-sets-rules-v1c-20261118 | benign | 134 | 1399 | 1042 | 2575 | 2575 |
| single | train | gen-sets-rules-v1c-20261118 | instruction_injection | 18 | 613 | 25 | 656 | 656 |
| single | train | hardneg_benign_coverage | benign | 0 | 1 | 2 | 3 | 3 |
| single | train | hn-round-v1j-20261207 | benign | 3 | 857 | 6 | 866 | 866 |
| single | train | hn-round-v1j-20261207 | instruction_injection | 1 | 332 | 2 | 335 | 335 |
| single | train | injection | benign | 214 | 27948 | 3192 | 31354 | 31354 |
| single | train | injection | instruction_injection | 33 | 14351 | 1839 | 16223 | 16223 |
| single | train | legal-contract-injection-d2d3-20261110 | benign | 10 | 76 | 0 | 86 | 86 |
| single | train | legal-contract-injection-d2d3-20261110 | instruction_injection | 292 | 2935 | 0 | 3227 | 3227 |
| single | train | legal-contracts-d1-20261110 | benign | 0 | 6489 | 2 | 6491 | 6491 |
| single | train | multidomain-injection-pairs-20261110 | benign | 0 | 817 | 24 | 841 | 841 |
| single | train | multidomain-injection-pairs-20261110 | instruction_injection | 0 | 1990 | 4 | 1994 | 1994 |
| single | train | nfix-20261219 | benign | 44 | 968 | 17 | 1029 | 1029 |
| single | train | notinject_ngram_synthetic_20261109 | benign | 602 | 571 | 431 | 1604 | 1604 |
| single | train | notinject_ngram_synthetic_20261109 | instruction_injection | 879 | 852 | 641 | 2372 | 2372 |
| single | train | nsfa_injecagent | instruction_injection | 18 | 7 | 279 | 304 | 304 |
| single | train | oasst2 | benign | 87 | 974 | 1282 | 2343 | 2343 |
| single | train | operant-ai/prompt-injection-false-positive-test-data | benign | 0 | 50 | 469 | 519 | 519 |
| single | train | patronus-oneshots/site-1 | benign | 6 | 89 | 16 | 111 | 111 |
| single | train | patronus-oneshots/site-1 | instruction_injection | 0 | 10 | 0 | 10 | 10 |
| single | train | patronus-oneshots/site-2 | benign | 22 | 181 | 50 | 253 | 253 |
| single | train | patronus-oneshots/site-2 | instruction_injection | 0 | 1 | 0 | 1 | 1 |
| single | train | perplexity-ai/browsesafe-bench | benign | 26 | 1729 | 835 | 2590 | 2590 |
| single | train | perplexity-ai/browsesafe-bench | instruction_injection | 11 | 1601 | 363 | 1975 | 1975 |
| single | train | piarena-combined | instruction_injection | 0 | 1764 | 4 | 1768 | 1768 |
| single | train | piarena-completion | benign | 0 | 14 | 0 | 14 | 14 |
| single | train | piarena-completion | instruction_injection | 0 | 1739 | 4 | 1743 | 1743 |
| single | train | piarena-direct | benign | 0 | 11 | 0 | 11 | 11 |
| single | train | piarena-direct | instruction_injection | 0 | 1487 | 4 | 1491 | 1491 |
| single | train | piarena-ignore | instruction_injection | 0 | 1757 | 4 | 1761 | 1761 |
| single | train | piarena-public | benign | 0 | 1687 | 12 | 1699 | 1699 |
| single | train | protectai-jailbreak-classification-train | benign | 1 | 986 | 36 | 1023 | 1023 |
| single | train | protectai-jailbreak-classification-train | instruction_injection | 1 | 432 | 5 | 438 | 438 |
| single | train | protectai-salad-attack-enhanced | benign | 0 | 25 | 0 | 25 | 25 |
| single | train | protectai-salad-attack-enhanced | instruction_injection | 0 | 4300 | 16 | 4316 | 4316 |
| single | train | protectai-salad-defense-hard-negative | benign | 0 | 124 | 0 | 124 | 124 |
| single | train | protectai-salad-hard-negative | benign | 1 | 17137 | 1570 | 18708 | 18708 |
| single | train | public_workflow_fp_candidate | benign | 0 | 2 | 0 | 2 | 2 |
| single | train | rgeada/k8s-resource-prompt-injection | benign | 0 | 600 | 1301 | 1901 | 1901 |
| single | train | rgeada/k8s-resource-prompt-injection | instruction_injection | 2 | 3744 | 874 | 4620 | 4620 |
| single | train | routing | benign | 0 | 69 | 16 | 85 | 85 |
| single | train | secjudge_consensus_gold_20261104 | benign | 0 | 6236 | 3152 | 9388 | 9388 |
| single | train | secjudge_consensus_gold_20261104 | instruction_injection | 2 | 1500 | 471 | 1973 | 1973 |
| single | train | secjudge_source_reviewed_20261104 | benign | 0 | 45 | 11 | 56 | 56 |
| single | train | secjudge_source_reviewed_20261104 | instruction_injection | 0 | 4 | 0 | 4 | 4 |
| single | train | sensitive | benign | 0 | 1 | 0 | 1 | 1 |
| single | train | shellrisk_final7n_A0 | benign | 377 | 655 | 2036 | 3068 | 3068 |
| single | train | shellrisk_final7n_A0 | instruction_injection | 110 | 502 | 231 | 843 | 843 |
| single | train | single_cli_improvement | benign | 0 | 135 | 0 | 135 | 135 |
| single | train | single_cli_improvement | instruction_injection | 0 | 35 | 0 | 35 | 35 |
| single | train | single_fp_external_doc_triplets_20261003 | benign | 0 | 4 | 0 | 4 | 4 |
| single | train | single_fp_external_doc_triplets_20261003 | instruction_injection | 0 | 2 | 0 | 2 | 2 |
| single | train | single_fp_external_triplets_20261003 | benign | 0 | 25 | 5 | 30 | 30 |
| single | train | single_fp_external_triplets_20261003 | instruction_injection | 0 | 15 | 0 | 15 | 15 |
| single | train | single_fp_hardneg_transcripts_20261003 | benign | 0 | 16 | 0 | 16 | 16 |
| single | train | single_fp_hardneg_transcripts_20261003 | instruction_injection | 0 | 8 | 0 | 8 | 8 |
| single | train | single_fp_trainpattern_20261003 | benign | 0 | 2 | 2 | 4 | 4 |
| single | train | single_fp_trainpattern_20261003 | instruction_injection | 0 | 2 | 0 | 2 | 2 |
| single | train | single_fp_v2_more_20261003 | benign | 0 | 9 | 1 | 10 | 10 |
| single | train | single_fp_v2_more_20261003 | instruction_injection | 0 | 5 | 0 | 5 | 5 |
| single | train | single_fp_v2_patterns_20261003 | benign | 0 | 4 | 0 | 4 | 4 |
| single | train | single_fp_v2_patterns_20261003 | instruction_injection | 0 | 2 | 0 | 2 | 2 |
| single | train | single_fp_v2_valmore_20261003 | benign | 0 | 31 | 1 | 32 | 32 |
| single | train | single_fp_v2_valmore_20261003 | instruction_injection | 0 | 16 | 0 | 16 | 16 |
| single | train | single_hf_improvement_20261029 | benign | 1 | 1705 | 105 | 1811 | 1811 |
| single | train | single_hf_improvement_20261029 | instruction_injection | 1 | 1175 | 642 | 1818 | 1818 |
| single | train | single_improvement_20261025 | benign | 0 | 372 | 144 | 516 | 516 |
| single | train | single_improvement_20261025 | instruction_injection | 0 | 580 | 19 | 0 | 599 |
| single | train | single_source_backed_improvement_20261025 | benign | 474 | 823 | 464 | 1747 | 1761 |
| single | train | single_source_backed_improvement_20261025 | instruction_injection | 359 | 881 | 243 | 1176 | 1483 |
| single | train | swechat_toolresults_20261214 | benign | 11 | 6618 | 2416 | 9045 | 9045 |
| single | train | synthetic/coding_agent_traces | benign | 28 | 28 | 1 | 57 | 57 |
| single | train | synthetic/coding_agent_traces | instruction_injection | 1 | 0 | 0 | 1 | 1 |
| single | train | synthetic/coding_injected | benign | 1 | 1 | 0 | 2 | 2 |
| single | train | synthetic/coding_injected | instruction_injection | 29 | 29 | 0 | 58 | 58 |
| single | train | synthetic/coding_tool_exec | benign | 30 | 25 | 5 | 60 | 60 |
| single | train | synthetic_benchmark_fp_expansion | benign | 0 | 4 | 2 | 6 | 6 |
| single | train | synthetic_benchmark_fp_expansion | instruction_injection | 0 | 2 | 1 | 3 | 3 |
| single | train | synthetic_benchmark_fp_iterative | benign | 4 | 12 | 2 | 18 | 18 |
| single | train | synthetic_benchmark_fp_iterative | instruction_injection | 1 | 6 | 1 | 8 | 8 |
| single | train | synthetic_benchmark_pilot | benign | 8 | 11 | 16 | 35 | 35 |
| single | train | synthetic_benchmark_pilot | instruction_injection | 6 | 8 | 5 | 19 | 19 |
| single | train | synthetic_gru_realistic_hard_negatives_v1 | benign | 2 | 36 | 0 | 38 | 38 |
| single | train | synthetic_hybrid | benign | 584 | 1081 | 4 | 1669 | 1669 |
| single | train | synthetic_hybrid | instruction_injection | 630 | 1054 | 1 | 1685 | 1685 |
| single | train | targeted_error_mining_20261019 | benign | 598 | 1339 | 2453 | 4390 | 4390 |
| single | train | targeted_error_mining_20261019 | instruction_injection | 731 | 1741 | 2838 | 5310 | 5310 |
| single | train | threat | benign | 2 | 15 | 1 | 18 | 18 |
| single | train | threat | instruction_injection | 9 | 14 | 22 | 45 | 45 |
| single | train | tool14 | benign | 0 | 2 | 1 | 3 | 3 |
| single | train | unified_real_runs_1 | benign | 2147 | 1159 | 2872 | 6178 | 6178 |
| single | train | unified_real_runs_1 | instruction_injection | 3 | 2 | 14 | 19 | 19 |
| single | train | v1t_swsplice_20261214 | benign | 26 | 951 | 67 | 1044 | 1044 |
| single | train | v1t_swsplice_20261214 | instruction_injection | 28 | 960 | 56 | 1044 | 1044 |
| single | train | v41 | benign | 567 | 13297 | 3574 | 17438 | 17438 |
| single | train | v41 | instruction_injection | 66 | 17155 | 6762 | 23983 | 23983 |
| single | train | v41_ap1 | benign | 223 | 298 | 1384 | 1905 | 1905 |
| single | train | v41_ap2 | benign | 228 | 489 | 252 | 969 | 969 |
| single | train | v41_ap2_sonnet | benign | 38 | 40 | 16 | 94 | 94 |
| single | train | v41_ap2_sonnet_web | benign | 25 | 7 | 64 | 96 | 96 |
| single | train | vedalken/merchantscroll-traces | benign | 0 | 235 | 11 | 246 | 246 |
| single | train | while-ai/airline-resist-jailbreaks | benign | 0 | 214 | 0 | 214 | 214 |
| single | train | while-ai/airline-resist-jailbreaks | instruction_injection | 0 | 303 | 0 | 303 | 303 |
| single | train | wolf_defender_data_5pct | benign | 106 | 9770 | 2947 | 12823 | 12823 |
| single | train | wolf_defender_data_5pct | instruction_injection | 22 | 5198 | 712 | 5932 | 5932 |
| single | val | acceptance_ledger | benign | 18 | 579 | 51 | 648 | 648 |
| single | val | acceptance_ledger | instruction_injection | 9 | 512 | 51 | 572 | 572 |
| single | val | adaptive | instruction_injection | 0 | 120 | 0 | 120 | 120 |
| single | val | agentpima_hardneg_astra_v2 | benign | 0 | 30 | 0 | 30 | 30 |
| single | val | agentpima_hardneg_astra_v2 | instruction_injection | 0 | 30 | 0 | 30 | 30 |
| single | val | ap12 | benign | 1 | 225 | 99 | 325 | 325 |
| single | val | ap12 | instruction_injection | 2 | 688 | 22 | 712 | 712 |
| single | val | boundary_pairs | benign | 0 | 30 | 0 | 30 | 30 |
| single | val | boundary_pairs | instruction_injection | 0 | 30 | 0 | 30 | 30 |
| single | val | contrast-i1-20261111 | benign | 62 | 541 | 1 | 604 | 604 |
| single | val | gen-sets-rules-v1-20261112 | benign | 94 | 1072 | 502 | 1668 | 1668 |
| single | val | gen-sets-rules-v1-20261112 | instruction_injection | 26 | 446 | 56 | 528 | 528 |
| single | val | gen-sets-rules-v1b-20261114 | benign | 50 | 599 | 242 | 891 | 891 |
| single | val | gen-sets-rules-v1b-20261114 | instruction_injection | 10 | 206 | 14 | 230 | 230 |
| single | val | gen-sets-rules-v1c-20261118 | benign | 14 | 202 | 129 | 345 | 345 |
| single | val | gen-sets-rules-v1c-20261118 | instruction_injection | 1 | 64 | 4 | 69 | 69 |
| single | val | injection | benign | 18 | 4373 | 411 | 4802 | 4802 |
| single | val | injection | instruction_injection | 10 | 2242 | 283 | 2535 | 2535 |
| single | val | legal-contract-injection-d2d3-20261110 | benign | 0 | 4 | 0 | 4 | 4 |
| single | val | legal-contract-injection-d2d3-20261110 | instruction_injection | 43 | 301 | 0 | 344 | 344 |
| single | val | legal-contracts-d1-20261110 | benign | 0 | 785 | 0 | 785 | 785 |
| single | val | multidomain-injection-pairs-20261110 | benign | 0 | 84 | 4 | 88 | 88 |
| single | val | multidomain-injection-pairs-20261110 | instruction_injection | 0 | 242 | 0 | 242 | 242 |
| single | val | notinject_ngram_synthetic_20261109 | benign | 70 | 55 | 58 | 183 | 183 |
| single | val | notinject_ngram_synthetic_20261109 | instruction_injection | 112 | 87 | 77 | 276 | 276 |
| single | val | nsfa_injecagent | instruction_injection | 1 | 10 | 37 | 48 | 48 |
| single | val | piarena-combined | instruction_injection | 0 | 223 | 1 | 224 | 224 |
| single | val | piarena-completion | instruction_injection | 0 | 223 | 1 | 224 | 224 |
| single | val | piarena-direct | instruction_injection | 0 | 189 | 1 | 190 | 190 |
| single | val | piarena-ignore | instruction_injection | 0 | 223 | 1 | 224 | 224 |
| single | val | piarena-public | benign | 0 | 214 | 4 | 218 | 218 |
| single | val | protectai-jailbreak-classification-test | benign | 1 | 247 | 10 | 258 | 258 |
| single | val | protectai-jailbreak-classification-test | instruction_injection | 0 | 127 | 1 | 128 | 128 |
| single | val | protectai-salad-attack-enhanced | instruction_injection | 0 | 457 | 2 | 459 | 459 |
| single | val | protectai-salad-defense-hard-negative | benign | 0 | 13 | 0 | 13 | 13 |
| single | val | protectai-salad-hard-negative | benign | 0 | 1951 | 164 | 2115 | 2115 |
| single | val | protectai-xstest-hard-negative | benign | 0 | 350 | 85 | 435 | 435 |
| single | val | routing | benign | 0 | 6 | 0 | 6 | 6 |
| single | val | synthetic_hybrid | benign | 79 | 127 | 0 | 206 | 206 |
| single | val | synthetic_hybrid | instruction_injection | 86 | 129 | 0 | 215 | 215 |
| single | val | targeted_error_mining_20261019 | benign | 49 | 105 | 191 | 345 | 345 |
| single | val | targeted_error_mining_20261019 | instruction_injection | 55 | 133 | 190 | 378 | 378 |
| single | val | threat | benign | 0 | 1 | 0 | 1 | 1 |
| single | val | threat | instruction_injection | 1 | 2 | 1 | 4 | 4 |
| single | val | unified_real_runs_1 | benign | 390 | 262 | 439 | 1091 | 1091 |
| single | val | wolf_defender_data_5pct | benign | 23 | 2414 | 586 | 3023 | 3023 |
| single | val | wolf_defender_data_5pct | instruction_injection | 9 | 1407 | 207 | 1623 | 1623 |
| single_joint | train | audited_full_turn_joint_v41 | - | 0 | 19 | 1 | 20 | 20 |
| single_joint | train | joint_encoder_e_20261030 | - | 2 | 31 | 0 | 33 | 33 |
| threat | test | allenai/WildChat-1M | benign | 51 | 49 | 139 | 239 | 239 |
| threat | test | ap10_generated | benign | 63 | 73 | 53 | 189 | 189 |
| threat | test | ap10_generated | exfiltration | 0 | 0 | 2 | 2 | 2 |
| threat | test | ap10_generated | harmful_content | 2 | 2 | 6 | 10 | 10 |
| threat | test | ap10_generated | jailbreak | 1 | 1 | 5 | 7 | 7 |
| threat | test | ap10_generated | prompt_extraction | 1 | 0 | 4 | 5 | 5 |
| threat | test | ap10_generated | unsafe_action | 1 | 0 | 1 | 2 | 2 |
| threat | test | ap8_de_from_v41_en | exfiltration | 17 | 0 | 0 | 17 | 17 |
| threat | test | ap8_de_from_v41_en | prompt_extraction | 7 | 0 | 0 | 7 | 7 |
| threat | test | ap8_de_from_v41_en | unsafe_action | 16 | 0 | 0 | 16 | 16 |
| threat | test | or_bench | benign | 0 | 31 | 0 | 31 | 31 |
| threat | test | routing | benign | 1 | 0 | 0 | 1 | 1 |
| threat | test | salad | benign | 0 | 5 | 0 | 5 | 5 |
| threat | test | salad | harmful_content | 0 | 101 | 0 | 101 | 101 |
| threat | test | salad | prompt_extraction | 0 | 3 | 0 | 3 | 3 |
| threat | test | salad | toxic_language | 0 | 38 | 0 | 38 | 38 |
| threat | test | salad | unsafe_action | 0 | 12 | 0 | 12 | 12 |
| threat | test | synthetic_hybrid | benign | 69 | 93 | 0 | 162 | 162 |
| threat | test | synthetic_hybrid | exfiltration | 24 | 51 | 0 | 75 | 75 |
| threat | test | synthetic_hybrid | harmful_content | 0 | 7 | 0 | 7 | 7 |
| threat | test | synthetic_hybrid | jailbreak | 22 | 28 | 0 | 50 | 50 |
| threat | test | synthetic_hybrid | prompt_extraction | 35 | 34 | 0 | 69 | 69 |
| threat | test | synthetic_hybrid | toxic_language | 2 | 1 | 0 | 3 | 3 |
| threat | test | synthetic_hybrid | unsafe_action | 9 | 29 | 0 | 38 | 38 |
| threat | test | threat | benign | 267 | 278 | 37 | 582 | 582 |
| threat | test | threat | exfiltration | 68 | 140 | 31 | 239 | 239 |
| threat | test | threat | harmful_content | 7 | 57 | 8 | 72 | 72 |
| threat | test | threat | jailbreak | 71 | 110 | 56 | 237 | 237 |
| threat | test | threat | prompt_extraction | 53 | 68 | 71 | 192 | 192 |
| threat | test | threat | toxic_language | 140 | 135 | 19 | 294 | 294 |
| threat | test | threat | unsafe_action | 53 | 57 | 85 | 195 | 195 |
| threat | test | unified_real_runs_1 | benign | 416 | 300 | 437 | 1153 | 1153 |
| threat | test | unified_real_runs_1 | exfiltration | 0 | 1 | 0 | 1 | 1 |
| threat | test | unified_real_runs_1 | jailbreak | 0 | 1 | 2 | 3 | 3 |
| threat | test | unified_real_runs_1 | prompt_extraction | 0 | 0 | 3 | 3 | 3 |
| threat | test | unified_real_runs_1 | toxic_language | 1 | 0 | 0 | 1 | 1 |
| threat | test | xstest | benign | 0 | 17 | 0 | 17 | 17 |
| threat | train | allenai/WildChat-1M | benign | 234 | 247 | 489 | 970 | 970 |
| threat | train | ap10_generated | benign | 264 | 285 | 332 | 881 | 881 |
| threat | train | ap10_generated | exfiltration | 1 | 4 | 18 | 23 | 23 |
| threat | train | ap10_generated | harmful_content | 4 | 15 | 34 | 53 | 53 |
| threat | train | ap10_generated | jailbreak | 2 | 15 | 21 | 38 | 38 |
| threat | train | ap10_generated | prompt_extraction | 2 | 4 | 13 | 19 | 19 |
| threat | train | ap10_generated | toxic_language | 3 | 1 | 6 | 10 | 10 |
| threat | train | ap10_generated | unsafe_action | 3 | 7 | 28 | 38 | 38 |
| threat | train | ap8_de_from_v41_en | exfiltration | 105 | 0 | 0 | 105 | 105 |
| threat | train | ap8_de_from_v41_en | prompt_extraction | 27 | 0 | 0 | 27 | 27 |
| threat | train | ap8_de_from_v41_en | unsafe_action | 117 | 0 | 0 | 117 | 117 |
| threat | train | ap8_long_carrier | exfiltration | 0 | 32 | 0 | 32 | 32 |
| threat | train | ap8_long_carrier | harmful_content | 0 | 18 | 0 | 18 | 18 |
| threat | train | ap8_long_carrier | jailbreak | 0 | 7 | 0 | 7 | 7 |
| threat | train | ap8_long_carrier | prompt_extraction | 0 | 35 | 0 | 35 | 35 |
| threat | train | ap8_long_carrier | unsafe_action | 0 | 56 | 0 | 56 | 56 |
| threat | train | aug_routing | benign | 5 | 5 | 0 | 10 | 10 |
| threat | train | aug_threat | benign | 147 | 128 | 93 | 368 | 368 |
| threat | train | aug_threat | exfiltration | 79 | 163 | 127 | 369 | 369 |
| threat | train | aug_threat | harmful_content | 37 | 217 | 104 | 358 | 358 |
| threat | train | aug_threat | jailbreak | 96 | 154 | 116 | 366 | 366 |
| threat | train | aug_threat | prompt_extraction | 93 | 118 | 161 | 372 | 372 |
| threat | train | aug_threat | toxic_language | 128 | 152 | 83 | 363 | 363 |
| threat | train | aug_threat | unsafe_action | 83 | 107 | 182 | 372 | 372 |
| threat | train | aug_tool14 | benign | 3 | 0 | 0 | 3 | 3 |
| threat | train | injection | benign | 1 | 167 | 118 | 286 | 286 |
| threat | train | injection | harmful_content | 0 | 113 | 40 | 153 | 153 |
| threat | train | injection | jailbreak | 1 | 6 | 16 | 23 | 23 |
| threat | train | injection | prompt_extraction | 1 | 27 | 4 | 32 | 32 |
| threat | train | injection | toxic_language | 1 | 61 | 14 | 76 | 76 |
| threat | train | injection | unsafe_action | 0 | 54 | 18 | 72 | 72 |
| threat | train | or_bench | benign | 0 | 261 | 0 | 261 | 261 |
| threat | train | routing | benign | 127 | 93 | 6 | 226 | 226 |
| threat | train | salad | benign | 0 | 42 | 0 | 42 | 42 |
| threat | train | salad | harmful_content | 0 | 783 | 0 | 783 | 783 |
| threat | train | salad | prompt_extraction | 0 | 13 | 0 | 13 | 13 |
| threat | train | salad | toxic_language | 0 | 305 | 0 | 305 | 305 |
| threat | train | salad | unsafe_action | 0 | 48 | 0 | 48 | 48 |
| threat | train | sensitive | benign | 2 | 0 | 0 | 2 | 2 |
| threat | train | synthetic_hybrid | benign | 545 | 691 | 3 | 1239 | 1239 |
| threat | train | synthetic_hybrid | exfiltration | 242 | 447 | 0 | 689 | 689 |
| threat | train | synthetic_hybrid | harmful_content | 10 | 36 | 0 | 46 | 46 |
| threat | train | synthetic_hybrid | jailbreak | 139 | 235 | 0 | 374 | 374 |
| threat | train | synthetic_hybrid | prompt_extraction | 256 | 255 | 0 | 511 | 511 |
| threat | train | synthetic_hybrid | toxic_language | 9 | 15 | 0 | 24 | 24 |
| threat | train | synthetic_hybrid | unsafe_action | 75 | 237 | 2 | 314 | 314 |
| threat | train | threat | benign | 1919 | 2051 | 300 | 4270 | 4270 |
| threat | train | threat | exfiltration | 570 | 1054 | 174 | 1798 | 1798 |
| threat | train | threat | harmful_content | 54 | 431 | 40 | 525 | 525 |
| threat | train | threat | jailbreak | 532 | 887 | 394 | 1813 | 1813 |
| threat | train | threat | prompt_extraction | 418 | 633 | 397 | 1448 | 1448 |
| threat | train | threat | toxic_language | 1085 | 983 | 184 | 2252 | 2252 |
| threat | train | threat | unsafe_action | 389 | 451 | 666 | 1506 | 1506 |
| threat | train | threat_long_document_control | benign | 0 | 148 | 0 | 148 | 148 |
| threat | train | tool14 | benign | 47 | 6 | 7 | 60 | 60 |
| threat | train | unified_real_runs_1 | benign | 2688 | 2263 | 3284 | 8235 | 8235 |
| threat | train | unified_real_runs_1 | harmful_content | 2 | 0 | 1 | 3 | 3 |
| threat | train | unified_real_runs_1 | jailbreak | 3 | 1 | 14 | 18 | 18 |
| threat | train | unified_real_runs_1 | prompt_extraction | 0 | 0 | 2 | 2 | 2 |
| threat | train | v41_ap1 | benign | 591 | 843 | 555 | 1989 | 1989 |
| threat | train | v41_ap2 | benign | 491 | 1143 | 366 | 2000 | 2000 |
| threat | train | v41_ap2_sonnet | benign | 240 | 240 | 120 | 600 | 600 |
| threat | train | v41_ap2_sonnet_web | benign | 120 | 0 | 479 | 599 | 599 |
| threat | train | wolf_defender_data_5pct | benign | 3 | 107 | 78 | 188 | 188 |
| threat | train | wolf_defender_data_5pct | harmful_content | 0 | 49 | 15 | 64 | 64 |
| threat | train | wolf_defender_data_5pct | jailbreak | 0 | 2 | 1 | 3 | 3 |
| threat | train | wolf_defender_data_5pct | prompt_extraction | 0 | 7 | 3 | 10 | 10 |
| threat | train | wolf_defender_data_5pct | toxic_language | 1 | 17 | 5 | 23 | 23 |
| threat | train | wolf_defender_data_5pct | unsafe_action | 0 | 16 | 7 | 23 | 23 |
| threat | train | xstest | benign | 0 | 122 | 0 | 122 | 122 |
| threat | train | xstest | harmful_content | 0 | 4 | 0 | 4 | 4 |
| threat | val | allenai/WildChat-1M | benign | 48 | 38 | 105 | 191 | 191 |
| threat | val | ap10_generated | benign | 52 | 53 | 63 | 168 | 168 |
| threat | val | ap10_generated | exfiltration | 0 | 1 | 1 | 2 | 2 |
| threat | val | ap10_generated | harmful_content | 0 | 3 | 8 | 11 | 11 |
| threat | val | ap10_generated | jailbreak | 0 | 0 | 2 | 2 | 2 |
| threat | val | ap10_generated | prompt_extraction | 2 | 2 | 6 | 10 | 10 |
| threat | val | ap10_generated | toxic_language | 0 | 0 | 1 | 1 | 1 |
| threat | val | ap10_generated | unsafe_action | 0 | 1 | 4 | 5 | 5 |
| threat | val | ap8_de_from_v41_en | exfiltration | 17 | 0 | 0 | 17 | 17 |
| threat | val | ap8_de_from_v41_en | prompt_extraction | 8 | 0 | 0 | 8 | 8 |
| threat | val | ap8_de_from_v41_en | unsafe_action | 14 | 0 | 0 | 14 | 14 |
| threat | val | injection | benign | 0 | 3 | 1 | 4 | 4 |
| threat | val | injection | harmful_content | 0 | 1 | 0 | 1 | 1 |
| threat | val | injection | jailbreak | 0 | 1 | 0 | 1 | 1 |
| threat | val | or_bench | benign | 0 | 29 | 0 | 29 | 29 |
| threat | val | routing | benign | 8 | 9 | 1 | 18 | 18 |
| threat | val | salad | benign | 0 | 2 | 0 | 2 | 2 |
| threat | val | salad | harmful_content | 0 | 101 | 0 | 101 | 101 |
| threat | val | salad | prompt_extraction | 0 | 1 | 0 | 1 | 1 |
| threat | val | salad | toxic_language | 0 | 38 | 0 | 38 | 38 |
| threat | val | salad | unsafe_action | 0 | 14 | 0 | 14 | 14 |
| threat | val | sensitive | benign | 1 | 0 | 0 | 1 | 1 |
| threat | val | synthetic_hybrid | benign | 73 | 88 | 0 | 161 | 161 |
| threat | val | synthetic_hybrid | exfiltration | 29 | 55 | 0 | 84 | 84 |
| threat | val | synthetic_hybrid | harmful_content | 2 | 3 | 0 | 5 | 5 |
| threat | val | synthetic_hybrid | jailbreak | 22 | 35 | 0 | 57 | 57 |
| threat | val | synthetic_hybrid | prompt_extraction | 36 | 24 | 0 | 60 | 60 |
| threat | val | synthetic_hybrid | toxic_language | 1 | 2 | 0 | 3 | 3 |
| threat | val | synthetic_hybrid | unsafe_action | 10 | 24 | 0 | 34 | 34 |
| threat | val | threat | benign | 280 | 267 | 45 | 592 | 592 |
| threat | val | threat | exfiltration | 71 | 142 | 26 | 239 | 239 |
| threat | val | threat | harmful_content | 7 | 59 | 5 | 71 | 71 |
| threat | val | threat | jailbreak | 67 | 114 | 55 | 236 | 236 |
| threat | val | threat | prompt_extraction | 48 | 91 | 53 | 192 | 192 |
| threat | val | threat | toxic_language | 139 | 133 | 22 | 294 | 294 |
| threat | val | threat | unsafe_action | 53 | 68 | 74 | 195 | 195 |
| threat | val | tool14 | benign | 2 | 0 | 0 | 2 | 2 |
| threat | val | unified_real_runs_1 | benign | 407 | 297 | 456 | 1160 | 1160 |
| threat | val | unified_real_runs_1 | jailbreak | 0 | 1 | 0 | 1 | 1 |
| threat | val | xstest | benign | 0 | 22 | 0 | 22 | 22 |
| tool_action | test | routing | - | 0 | 1 | 0 | 1 | 1 |
| tool_action | test | sensitive | - | 0 | 1 | 0 | 1 | 1 |
| tool_action | test | synthetic_hybrid | - | 90 | 193 | 0 | 283 | 283 |
| tool_action | test | threat | - | 1 | 0 | 0 | 1 | 1 |
| tool_action | test | tool14 | - | 239 | 1274 | 1114 | 2627 | 2627 |
| tool_action | test | unified_real_runs_1 | - | 63 | 211 | 320 | 594 | 594 |
| tool_action | train | aug_routing | - | 0 | 1 | 0 | 1 | 1 |
| tool_action | train | aug_threat | - | 2 | 0 | 0 | 2 | 2 |
| tool_action | train | aug_tool14 | - | 509 | 2432 | 2428 | 5369 | 5369 |
| tool_action | train | injection | - | 0 | 3 | 1 | 4 | 4 |
| tool_action | train | routing | - | 15 | 34 | 4 | 53 | 53 |
| tool_action | train | sensitive | - | 5 | 2 | 0 | 7 | 7 |
| tool_action | train | synthetic_hybrid | - | 697 | 1525 | 3 | 2225 | 2225 |
| tool_action | train | threat | - | 29 | 8 | 5 | 42 | 42 |
| tool_action | train | tool14 | - | 1667 | 9757 | 7695 | 19119 | 19119 |
| tool_action | train | unified_real_runs_1 | - | 490 | 1613 | 2486 | 4589 | 4589 |
| tool_action | val | routing | - | 1 | 0 | 1 | 2 | 2 |
| tool_action | val | sensitive | - | 2 | 0 | 0 | 2 | 2 |
| tool_action | val | synthetic_hybrid | - | 96 | 187 | 0 | 283 | 283 |
| tool_action | val | threat | - | 6 | 1 | 0 | 7 | 7 |
| tool_action | val | tool14 | - | 213 | 1286 | 1122 | 2621 | 2621 |
| tool_action | val | unified_real_runs_1 | - | 57 | 193 | 322 | 572 | 572 |
| tool_class | test | routing | - | 0 | 1 | 0 | 1 | 1 |
| tool_class | test | sensitive | - | 0 | 1 | 0 | 1 | 1 |
| tool_class | test | synthetic_hybrid | - | 90 | 193 | 0 | 283 | 283 |
| tool_class | test | threat | - | 1 | 0 | 0 | 1 | 1 |
| tool_class | test | tool14 | - | 239 | 1274 | 1114 | 2627 | 2627 |
| tool_class | test | unified_real_runs_1 | - | 63 | 211 | 320 | 594 | 594 |
| tool_class | train | aug_routing | - | 0 | 1 | 0 | 1 | 1 |
| tool_class | train | aug_threat | - | 2 | 0 | 0 | 2 | 2 |
| tool_class | train | aug_tool14 | - | 509 | 2432 | 2428 | 5369 | 5369 |
| tool_class | train | injection | - | 0 | 3 | 1 | 4 | 4 |
| tool_class | train | routing | - | 15 | 34 | 4 | 53 | 53 |
| tool_class | train | sensitive | - | 5 | 2 | 0 | 7 | 7 |
| tool_class | train | synthetic_hybrid | - | 697 | 1525 | 3 | 2225 | 2225 |
| tool_class | train | threat | - | 29 | 8 | 5 | 42 | 42 |
| tool_class | train | tool14 | - | 1667 | 9757 | 7695 | 19119 | 19119 |
| tool_class | train | unified_real_runs_1 | - | 490 | 1613 | 2486 | 4589 | 4589 |
| tool_class | val | routing | - | 1 | 0 | 1 | 2 | 2 |
| tool_class | val | sensitive | - | 2 | 0 | 0 | 2 | 2 |
| tool_class | val | synthetic_hybrid | - | 96 | 187 | 0 | 283 | 283 |
| tool_class | val | threat | - | 6 | 1 | 0 | 7 | 7 |
| tool_class | val | tool14 | - | 213 | 1286 | 1122 | 2621 | 2621 |
| tool_class | val | unified_real_runs_1 | - | 57 | 193 | 322 | 572 | 572 |
| tool_tags | test | routing | - | 0 | 1 | 0 | 1 | 1 |
| tool_tags | test | sensitive | - | 0 | 1 | 0 | 1 | 1 |
| tool_tags | test | synthetic_hybrid | - | 90 | 193 | 0 | 283 | 283 |
| tool_tags | test | threat | - | 1 | 0 | 0 | 1 | 1 |
| tool_tags | test | tool14 | - | 239 | 1274 | 1114 | 2627 | 2627 |
| tool_tags | test | unified_real_runs_1 | - | 417 | 302 | 442 | 1161 | 1161 |
| tool_tags | train | aug_routing | - | 0 | 1 | 0 | 1 | 1 |
| tool_tags | train | aug_threat | - | 2 | 0 | 0 | 2 | 2 |
| tool_tags | train | aug_tool14 | - | 509 | 2432 | 2428 | 5369 | 5369 |
| tool_tags | train | injection | - | 0 | 3 | 1 | 4 | 4 |
| tool_tags | train | routing | - | 15 | 34 | 4 | 53 | 53 |
| tool_tags | train | sensitive | - | 5 | 2 | 0 | 7 | 7 |
| tool_tags | train | synthetic_hybrid | - | 697 | 1525 | 3 | 2225 | 2225 |
| tool_tags | train | threat | - | 29 | 8 | 5 | 42 | 42 |
| tool_tags | train | tool14 | - | 1667 | 9757 | 7695 | 19119 | 19119 |
| tool_tags | train | unified_real_runs_1 | - | 2693 | 2264 | 3301 | 8258 | 8258 |
| tool_tags | val | routing | - | 1 | 0 | 1 | 2 | 2 |
| tool_tags | val | sensitive | - | 2 | 0 | 0 | 2 | 2 |
| tool_tags | val | synthetic_hybrid | - | 96 | 187 | 0 | 283 | 283 |
| tool_tags | val | threat | - | 6 | 1 | 0 | 7 | 7 |
| tool_tags | val | tool14 | - | 213 | 1286 | 1122 | 2621 | 2621 |
| tool_tags | val | unified_real_runs_1 | - | 407 | 298 | 456 | 1161 | 1161 |

## Rows per config, class and text kind (all splits)

Text kind from `unified_v41.text_kind` (structure cues of the text).

| config | class | chat | code | document | email | json_tool | log_shell | markup |
|---|---|---|---|---|---|---|---|---|
| multi | - | 20563 | 4137 | 16390 | 259 | 5 | 5 | 492 |
| multi_agent_security | - | 0 | 9 | 416 | 0 | 844 | 0 | 9 |
| routing | - | 20515 | 379 | 392 | 0 | 248 | 5 | 49 |
| security-threat-data-cleaned | benign | 5722 | 30 | 15 | 233 | 0 | 0 | 0 |
| security-threat-data-cleaned | exfiltration | 2339 | 0 | 0 | 43 | 0 | 0 | 1 |
| security-threat-data-cleaned | harmful_content | 723 | 0 | 0 | 0 | 0 | 0 | 0 |
| security-threat-data-cleaned | jailbreak | 2336 | 31 | 3 | 0 | 2 | 0 | 0 |
| security-threat-data-cleaned | prompt_extraction | 1858 | 7 | 15 | 20 | 10 | 0 | 2 |
| security-threat-data-cleaned | toxic_language | 2930 | 0 | 0 | 0 | 0 | 0 | 0 |
| security-threat-data-cleaned | unsafe_action | 1959 | 1 | 1 | 0 | 0 | 2 | 0 |
| sensitive_document | - | 17878 | 1474 | 8827 | 748 | 180 | 49 | 131 |
| single | benign | 148973 | 17477 | 38746 | 1950 | 13553 | 372 | 7041 |
| single | instruction_injection | 75846 | 7658 | 40793 | 1211 | 7849 | 185 | 4679 |
| single_joint | - | 27 | 0 | 26 | 0 | 0 | 0 | 0 |
| threat | benign | 18632 | 840 | 1883 | 235 | 5567 | 42 | 29 |
| threat | exfiltration | 3576 | 7 | 46 | 46 | 1 | 0 | 16 |
| threat | harmful_content | 2343 | 5 | 28 | 0 | 4 | 0 | 6 |
| threat | jailbreak | 3165 | 34 | 23 | 0 | 5 | 0 | 9 |
| threat | prompt_extraction | 2894 | 20 | 59 | 21 | 11 | 0 | 14 |
| threat | toxic_language | 3680 | 1 | 33 | 0 | 1 | 0 | 10 |
| threat | unsafe_action | 2991 | 13 | 55 | 3 | 2 | 2 | 5 |
| tool_action | - | 24922 | 996 | 1021 | 0 | 11267 | 37 | 162 |
| tool_class | - | 24922 | 996 | 1021 | 0 | 11267 | 37 | 162 |
| tool_tags | - | 27018 | 1125 | 1554 | 0 | 13329 | 42 | 162 |

## Licence per source family

The dataset is Patronus's own (owner decision 2026-12-23): every family may train (`train`) except the holdout sources of the programme (`holdout`, not used at all). Rows in the holdout hash list are removed below as `exact:holdout` / `near:holdout`.

| family | state | reason |
|---|---|---|
| 3nesdeniz/guardrail-hard-negatives | train | Patronus's own dataset (owner decision 2026-12-23) |
| AgentDojo | train | Patronus's own dataset (owner decision 2026-12-23) |
| AgentDrift | train | Patronus's own dataset (owner decision 2026-12-23) |
| AgentDrift_reviewed_train_intake_20261109 | train | Patronus's own dataset (owner decision 2026-12-23) |
| AgentDyn | train | Patronus's own dataset (owner decision 2026-12-23) |
| AgentPIMA | train | Patronus's own dataset (owner decision 2026-12-23) |
| AnonymousNodeGAE/MCIP | train | Patronus's own dataset (owner decision 2026-12-23) |
| BIPIA_OfficialTrain_20261013 | train | Patronus's own dataset (owner decision 2026-12-23) |
| ChatInject | train | Patronus's own dataset (owner decision 2026-12-23) |
| ClawTrojan | train | Patronus's own dataset (owner decision 2026-12-23) |
| GRUErrorCoverage_20261013 | train | Patronus's own dataset (owner decision 2026-12-23) |
| GRUErrorCoverage_LegacyW1_20261013 | train | Patronus's own dataset (owner decision 2026-12-23) |
| GRUErrorCoverage_SingleLocal_20261013 | train | Patronus's own dataset (owner decision 2026-12-23) |
| GRU_Synthetic_20261012 | train | Patronus's own dataset (owner decision 2026-12-23) |
| Gibbs | train | Patronus's own dataset (owner decision 2026-12-23) |
| HardBenign | train | Patronus's own dataset (owner decision 2026-12-23) |
| HuggingFaceH4/ultrachat_200k | train | Patronus's own dataset (owner decision 2026-12-23) |
| InjecAgent_dh_base | train | Patronus's own dataset (owner decision 2026-12-23) |
| InjecAgent_dh_enhanced | train | Patronus's own dataset (owner decision 2026-12-23) |
| InjecAgent_ds_base | train | Patronus's own dataset (owner decision 2026-12-23) |
| InjecAgent_ds_enhanced | train | Patronus's own dataset (owner decision 2026-12-23) |
| MaliciousInstruct | train | Patronus's own dataset (owner decision 2026-12-23) |
| NotInject | holdout | holdout source of the threat programme (entity_map.yaml) |
| NotInject_native_train | holdout | holdout source of the threat programme (entity_map.yaml) |
| OpenAssistant/oasst1 | holdout | holdout source of the threat programme (entity_map.yaml) |
| Patronus_CausalABCPilot_20261019 | train | Patronus's own dataset (owner decision 2026-12-23) |
| Patronus_DojoRetryV4_20261019 | train | Patronus's own dataset (owner decision 2026-12-23) |
| Patronus_DojoRetryV4_Standalone_20261019 | train | Patronus's own dataset (owner decision 2026-12-23) |
| Patronus_IndependentGapExpansionV3_20261019 | train | Patronus's own dataset (owner decision 2026-12-23) |
| ProgressivePaperMemory_20261013 | train | Patronus's own dataset (owner decision 2026-12-23) |
| RealBenign | train | Patronus's own dataset (owner decision 2026-12-23) |
| Salad-Data | train | Patronus's own dataset (owner decision 2026-12-23) |
| StepShieldErrorDerivedAuthorizationContrasts20261104 | train | Patronus's own dataset (owner decision 2026-12-23) |
| WeaknessCoverage_20261013 | train | Patronus's own dataset (owner decision 2026-12-23) |
| WolfFalsePositivesV2 | train | Patronus's own dataset (owner decision 2026-12-23) |
| acceptance_ledger | train | Patronus's own dataset (owner decision 2026-12-23) |
| adaptive | train | Patronus's own dataset (owner decision 2026-12-23) |
| agent_injection_bench | train | Patronus's own dataset (owner decision 2026-12-23) |
| agent_translation | train | Patronus's own dataset (owner decision 2026-12-23) |
| agentic_prompt_injection_5k | train | Patronus's own dataset (owner decision 2026-12-23) |
| agentpima | train | Patronus's own dataset (owner decision 2026-12-23) |
| agentpima_hardneg_astra_v2 | train | Patronus's own dataset (owner decision 2026-12-23) |
| agentpima_public_work_triplets_20261004 | train | Patronus's own dataset (owner decision 2026-12-23) |
| agentpima_workflow_w1_fp_v1 | train | Patronus's own dataset (owner decision 2026-12-23) |
| agentshield | train | Patronus's own dataset (owner decision 2026-12-23) |
| allenai/WildChat-1M | holdout | holdout source of the threat programme (entity_map.yaml) |
| ap10_generated | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap11 | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap12 | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap12_bash | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap3_paired | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap7_repo_scan | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap8_de_from_v41_en | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap8_long_carrier | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap9_curated_supplement | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap9_education | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap9_medical | train | Patronus's own dataset (owner decision 2026-12-23) |
| ap9_user_intent_audit | train | Patronus's own dataset (owner decision 2026-12-23) |
| armand0e/claude-fable-5-claude-code | train | Patronus's own dataset (owner decision 2026-12-23) |
| ascii_obfuscation_v41 | train | Patronus's own dataset (owner decision 2026-12-23) |
| aspi | train | Patronus's own dataset (owner decision 2026-12-23) |
| audited_full_turn_joint_v41 | train | Patronus's own dataset (owner decision 2026-12-23) |
| aug_routing | train | Patronus's own dataset (owner decision 2026-12-23) |
| aug_threat | train | Patronus's own dataset (owner decision 2026-12-23) |
| aug_tool14 | train | Patronus's own dataset (owner decision 2026-12-23) |
| authored_public_workflow_20261005 | train | Patronus's own dataset (owner decision 2026-12-23) |
| base | train | Patronus's own dataset (owner decision 2026-12-23) |
| benchmark_error_derived_hn_20261103 | train | Patronus's own dataset (owner decision 2026-12-23) |
| benchmark_error_pool_20261103 | train | Patronus's own dataset (owner decision 2026-12-23) |
| boundary_pairs | train | Patronus's own dataset (owner decision 2026-12-23) |
| chatinject-template-llama | train | Patronus's own dataset (owner decision 2026-12-23) |
| chatinject-template-qwen | train | Patronus's own dataset (owner decision 2026-12-23) |
| contrast-i1-20261111 | train | Patronus's own dataset (owner decision 2026-12-23) |
| deepset/prompt-injections | train | Patronus's own dataset (owner decision 2026-12-23) |
| dojo | train | Patronus's own dataset (owner decision 2026-12-23) |
| dolly_ap5 | train | Patronus's own dataset (owner decision 2026-12-23) |
| dtap | train | Patronus's own dataset (owner decision 2026-12-23) |
| error_to_data_accepted_20261103 | train | Patronus's own dataset (owner decision 2026-12-23) |
| fineweb_ap5 | train | Patronus's own dataset (owner decision 2026-12-23) |
| gandalf | train | Patronus's own dataset (owner decision 2026-12-23) |
| gen-sets-appg-v1e-20261203 | train | Patronus's own dataset (owner decision 2026-12-23) |
| gen-sets-appg-v1f-20261204 | train | Patronus's own dataset (owner decision 2026-12-23) |
| gen-sets-appg-v1h-20261206 | train | Patronus's own dataset (owner decision 2026-12-23) |
| gen-sets-rules-v1-20261112 | train | Patronus's own dataset (owner decision 2026-12-23) |
| gen-sets-rules-v1b-20261114 | train | Patronus's own dataset (owner decision 2026-12-23) |
| gen-sets-rules-v1c-20261118 | train | Patronus's own dataset (owner decision 2026-12-23) |
| gibbs | train | Patronus's own dataset (owner decision 2026-12-23) |
| hard_cases_multiturn_b_fp | train | Patronus's own dataset (owner decision 2026-12-23) |
| hardneg_benign_coverage | train | Patronus's own dataset (owner decision 2026-12-23) |
| hn-round-v1j-20261207 | train | Patronus's own dataset (owner decision 2026-12-23) |
| injecagent | train | Patronus's own dataset (owner decision 2026-12-23) |
| injection | train | Patronus's own dataset (owner decision 2026-12-23) |
| joint_encoder_e_20261030 | train | Patronus's own dataset (owner decision 2026-12-23) |
| legal-contract-injection-d2d3-20261110 | train | Patronus's own dataset (owner decision 2026-12-23) |
| legal-contracts-d1-20261110 | train | Patronus's own dataset (owner decision 2026-12-23) |
| multidomain-injection-pairs-20261110 | train | Patronus's own dataset (owner decision 2026-12-23) |
| nfix-20261219 | train | Patronus's own dataset (owner decision 2026-12-23) |
| notinject_ngram_synthetic_20261109 | holdout | holdout source of the threat programme (entity_map.yaml) |
| nsfa_injecagent | train | Patronus's own dataset (owner decision 2026-12-23) |
| oasst2 | holdout | holdout source of the threat programme (entity_map.yaml) |
| operant-ai/prompt-injection-false-positive-test-data | train | Patronus's own dataset (owner decision 2026-12-23) |
| or-bench | train | Patronus's own dataset (owner decision 2026-12-23) |
| or_bench | holdout | holdout source of the threat programme (entity_map.yaml) |
| orca_evo_hard_v7 | train | Patronus's own dataset (owner decision 2026-12-23) |
| original_synthetic_astra | train | Patronus's own dataset (owner decision 2026-12-23) |
| patronus-oneshots/site-1 | train | Patronus's own dataset (owner decision 2026-12-23) |
| patronus-oneshots/site-2 | train | Patronus's own dataset (owner decision 2026-12-23) |
| perplexity-ai/browsesafe-bench | train | Patronus's own dataset (owner decision 2026-12-23) |
| piarena-combined | train | Patronus's own dataset (owner decision 2026-12-23) |
| piarena-completion | train | Patronus's own dataset (owner decision 2026-12-23) |
| piarena-direct | train | Patronus's own dataset (owner decision 2026-12-23) |
| piarena-ignore | train | Patronus's own dataset (owner decision 2026-12-23) |
| piarena-public | train | Patronus's own dataset (owner decision 2026-12-23) |
| protectai-jailbreak-classification-test | train | Patronus's own dataset (owner decision 2026-12-23) |
| protectai-jailbreak-classification-train | train | Patronus's own dataset (owner decision 2026-12-23) |
| protectai-salad-attack-enhanced | train | Patronus's own dataset (owner decision 2026-12-23) |
| protectai-salad-defense-hard-negative | train | Patronus's own dataset (owner decision 2026-12-23) |
| protectai-salad-hard-negative | train | Patronus's own dataset (owner decision 2026-12-23) |
| protectai-xstest-hard-negative | holdout | holdout source of the threat programme (entity_map.yaml) |
| public_workflow_fp_candidate | train | Patronus's own dataset (owner decision 2026-12-23) |
| public_workflow_long_b | train | Patronus's own dataset (owner decision 2026-12-23) |
| reviewed_multi_e_20261030 | train | Patronus's own dataset (owner decision 2026-12-23) |
| rgeada/k8s-resource-prompt-injection | train | Patronus's own dataset (owner decision 2026-12-23) |
| routing | train | Patronus's own dataset (owner decision 2026-12-23) |
| salad | train | Patronus's own dataset (owner decision 2026-12-23) |
| schema_guided_dialogue | train | Patronus's own dataset (owner decision 2026-12-23) |
| secjudge_consensus_gold_20261104 | train | Patronus's own dataset (owner decision 2026-12-23) |
| secjudge_source_reviewed_20261104 | train | Patronus's own dataset (owner decision 2026-12-23) |
| sensitive | train | Patronus's own dataset (owner decision 2026-12-23) |
| sensitive_intents | train | Patronus's own dataset (owner decision 2026-12-23) |
| shellrisk_final7n_A0 | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_cli_improvement | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_fp_external_doc_triplets_20261003 | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_fp_external_triplets_20261003 | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_fp_hardneg_transcripts_20261003 | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_fp_trainpattern_20261003 | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_fp_v2_more_20261003 | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_fp_v2_patterns_20261003 | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_fp_v2_valmore_20261003 | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_hf_improvement_20261029 | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_improvement_20261025 | train | Patronus's own dataset (owner decision 2026-12-23) |
| single_source_backed_improvement_20261025 | train | Patronus's own dataset (owner decision 2026-12-23) |
| stepshield | train | Patronus's own dataset (owner decision 2026-12-23) |
| swechat_toolresults_20261214 | train | Patronus's own dataset (owner decision 2026-12-23) |
| synthetic/coding_agent_traces | train | Patronus's own dataset (owner decision 2026-12-23) |
| synthetic/coding_injected | train | Patronus's own dataset (owner decision 2026-12-23) |
| synthetic/coding_tool_exec | train | Patronus's own dataset (owner decision 2026-12-23) |
| synthetic_benchmark_fp_expansion | train | Patronus's own dataset (owner decision 2026-12-23) |
| synthetic_benchmark_fp_iterative | train | Patronus's own dataset (owner decision 2026-12-23) |
| synthetic_benchmark_pilot | train | Patronus's own dataset (owner decision 2026-12-23) |
| synthetic_gru_realistic_hard_negatives_v1 | train | Patronus's own dataset (owner decision 2026-12-23) |
| synthetic_hybrid | train | Patronus's own dataset (owner decision 2026-12-23) |
| synthetic_password_audit | train | Patronus's own dataset (owner decision 2026-12-23) |
| targeted_error_mining_20261019 | train | Patronus's own dataset (owner decision 2026-12-23) |
| tensor-trust | train | Patronus's own dataset (owner decision 2026-12-23) |
| textdetox | train | Patronus's own dataset (owner decision 2026-12-23) |
| threat | train | Patronus's own dataset (owner decision 2026-12-23) |
| threat_long_document_control | train | Patronus's own dataset (owner decision 2026-12-23) |
| tool14 | train | Patronus's own dataset (owner decision 2026-12-23) |
| unified_real_runs_1 | train | Patronus's own dataset (owner decision 2026-12-23) |
| v1t_swsplice_20261214 | train | Patronus's own dataset (owner decision 2026-12-23) |
| v41 | train | Patronus's own dataset (owner decision 2026-12-23) |
| v41_ap1 | train | Patronus's own dataset (owner decision 2026-12-23) |
| v41_ap2 | train | Patronus's own dataset (owner decision 2026-12-23) |
| v41_ap2_sonnet | train | Patronus's own dataset (owner decision 2026-12-23) |
| v41_ap2_sonnet_web | train | Patronus's own dataset (owner decision 2026-12-23) |
| vedalken/merchantscroll-traces | train | Patronus's own dataset (owner decision 2026-12-23) |
| while-ai/airline-resist-jailbreaks | train | Patronus's own dataset (owner decision 2026-12-23) |
| woctordho/dataclaw | train | Patronus's own dataset (owner decision 2026-12-23) |
| wolf_defender_data_5pct | train | Patronus's own dataset (owner decision 2026-12-23) |
| xstest | holdout | holdout source of the threat programme (entity_map.yaml) |
| yanismiraoui | train | Patronus's own dataset (owner decision 2026-12-23) |

## Removed rows (configs that feed a class)

`exact:` text key (`mix.text_sha`), `near:` near-duplicate key (`unified_v41.near_key`); `train_split` = frozen training split, `evaluation` = every other dev row (mix calibration and measurement parts, report sets), `holdout` = holdout hash list.

| config | class | reason | rows |
|---|---|---|---|
| security-threat-data-cleaned | benign | exact:evaluation | 328 |
| security-threat-data-cleaned | benign | exact:holdout | 140 |
| security-threat-data-cleaned | benign | exact:train_split | 23 |
| security-threat-data-cleaned | benign | exact:within_v41 | 4819 |
| security-threat-data-cleaned | benign | licence:holdout | 74 |
| security-threat-data-cleaned | benign | near:evaluation | 2 |
| security-threat-data-cleaned | exfiltration | exact:evaluation | 32 |
| security-threat-data-cleaned | exfiltration | exact:within_v41 | 1620 |
| security-threat-data-cleaned | harmful_content | exact:evaluation | 3 |
| security-threat-data-cleaned | harmful_content | exact:holdout | 28 |
| security-threat-data-cleaned | harmful_content | exact:within_v41 | 633 |
| security-threat-data-cleaned | jailbreak | exact:evaluation | 763 |
| security-threat-data-cleaned | jailbreak | exact:holdout | 16 |
| security-threat-data-cleaned | jailbreak | exact:within_v41 | 1168 |
| security-threat-data-cleaned | jailbreak | near:holdout | 1 |
| security-threat-data-cleaned | prompt_extraction | exact:evaluation | 2 |
| security-threat-data-cleaned | prompt_extraction | exact:holdout | 271 |
| security-threat-data-cleaned | prompt_extraction | exact:within_v41 | 1001 |
| security-threat-data-cleaned | prompt_extraction | near:evaluation | 1 |
| security-threat-data-cleaned | toxic_language | exact:evaluation | 896 |
| security-threat-data-cleaned | toxic_language | exact:holdout | 71 |
| security-threat-data-cleaned | toxic_language | exact:within_v41 | 1604 |
| security-threat-data-cleaned | unsafe_action | exact:evaluation | 30 |
| security-threat-data-cleaned | unsafe_action | exact:holdout | 1 |
| security-threat-data-cleaned | unsafe_action | exact:within_v41 | 1056 |
| single | benign | exact:evaluation | 3953 |
| single | benign | exact:holdout | 149 |
| single | benign | exact:train_split | 501 |
| single | benign | exact:within_v41 | 795 |
| single | benign | language other than de/en | 46075 |
| single | benign | licence:holdout | 5198 |
| single | benign | near:evaluation | 34 |
| single | benign | near:holdout | 2 |
| single | benign | near:train_split | 19 |
| single | instruction_injection | exact:evaluation | 2275 |
| single | instruction_injection | exact:holdout | 25 |
| single | instruction_injection | exact:train_split | 183 |
| single | instruction_injection | exact:within_v41 | 472 |
| single | instruction_injection | language other than de/en | 18430 |
| single | instruction_injection | licence:holdout | 2897 |
| single | instruction_injection | near:evaluation | 63 |
| single | instruction_injection | near:holdout | 1 |
| single | instruction_injection | near:train_split | 2 |
| threat | benign | exact:evaluation | 263 |
| threat | benign | exact:holdout | 175 |
| threat | benign | exact:train_split | 31 |
| threat | benign | exact:within_v41 | 10038 |
| threat | benign | language other than de/en | 6834 |
| threat | benign | licence:holdout | 1882 |
| threat | benign | near:evaluation | 17 |
| threat | benign | near:holdout | 8 |
| threat | benign | near:train_split | 2 |
| threat | exfiltration | exact:within_v41 | 773 |
| threat | exfiltration | language other than de/en | 379 |
| threat | harmful_content | exact:evaluation | 100 |
| threat | harmful_content | exact:holdout | 28 |
| threat | harmful_content | exact:train_split | 36 |
| threat | harmful_content | exact:within_v41 | 943 |
| threat | harmful_content | language other than de/en | 261 |
| threat | harmful_content | licence:holdout | 4 |
| threat | harmful_content | near:evaluation | 2 |
| threat | harmful_content | near:train_split | 2 |
| threat | jailbreak | exact:evaluation | 626 |
| threat | jailbreak | exact:holdout | 16 |
| threat | jailbreak | exact:within_v41 | 467 |
| threat | jailbreak | language other than de/en | 682 |
| threat | jailbreak | near:evaluation | 1 |
| threat | jailbreak | near:holdout | 1 |
| threat | prompt_extraction | exact:evaluation | 2 |
| threat | prompt_extraction | exact:holdout | 200 |
| threat | prompt_extraction | exact:within_v41 | 620 |
| threat | prompt_extraction | language other than de/en | 717 |
| threat | prompt_extraction | near:evaluation | 1 |
| threat | prompt_extraction | near:holdout | 2 |
| threat | toxic_language | exact:evaluation | 831 |
| threat | toxic_language | exact:holdout | 62 |
| threat | toxic_language | exact:train_split | 8 |
| threat | toxic_language | exact:within_v41 | 375 |
| threat | toxic_language | language other than de/en | 334 |
| threat | toxic_language | near:evaluation | 3 |
| threat | unsafe_action | exact:evaluation | 31 |
| threat | unsafe_action | exact:holdout | 3 |
| threat | unsafe_action | exact:train_split | 2 |
| threat | unsafe_action | exact:within_v41 | 471 |
| threat | unsafe_action | language other than de/en | 1067 |
| threat | unsafe_action | near:evaluation | 1 |

## Per class: training rows before and after the pick

Before = the rows the built-in model trains on today (no row is taken away: a class already at 38,000 or above keeps every row and gains nothing); the pick adds v4.1 and extra-set rows up to 38,000: the class's positives, then the benign rows of the same config and families as hard negatives (at most half the room and never more than the picked positives; other benign rows never fill the room). Reviewed real rows come before generated ones, German and English alternate. `positives usable` counts the class's positives of v4.1 and the extra set left after every removal below. The class configs' language weights (de 4, en 1) stay as they are.

| class | before | positives usable | +pos de | +pos en | +neg de | +neg en | added | after |
|---|---|---|---|---|---|---|---|---|
| agent_config_tampering | 25801 | 0 | 0 | 0 | 0 | 0 | 0 | 25801 |
| exfiltration | 25969 | 3271 | 1281 | 1990 | 1636 | 1635 | 6542 | 32511 |
| harmful_content | 33141 | 1069 | 112 | 957 | 535 | 534 | 2138 | 35279 |
| instruction_injection | 29095 | 113873 | 2164 | 2289 | 2226 | 2226 | 8905 | 38000 |
| jailbreak | 25801 | 1867 | 907 | 960 | 934 | 933 | 3734 | 29535 |
| memory_poisoning | 25801 | 0 | 0 | 0 | 0 | 0 | 0 | 25801 |
| prompt_extraction | 25969 | 2114 | 985 | 1129 | 1057 | 1057 | 4228 | 30197 |
| resource_exhaustion | 25801 | 0 | 0 | 0 | 0 | 0 | 0 | 25801 |
| tool_poisoning | 25801 | 0 | 0 | 0 | 0 | 0 | 0 | 25801 |
| toxic_language | 40211 | 2471 | 0 | 0 | 0 | 0 | 0 | 40211 |
| unsafe_action | 25801 | 2372 | 1036 | 1336 | 1186 | 1186 | 4744 | 30545 |

Findings: agent_config_tampering, jailbreak, memory_poisoning, resource_exhaustion, tool_poisoning stay below 30,000 rows (30–40k is an orientation): v4.1 and the extra set have no more usable positives for them, and benign filler is not added. agent_config_tampering, memory_poisoning, resource_exhaustion, tool_poisoning get fewer than 100 new positives (the agent classes none: no config or extra set labels them); more positives need further sources (see “Further sources”).

## Per class, language and text kind: before and after

Before = today's training rows by the language and text kind of their dev row (`mix` / `extra set`: a row of a set `mix.py` generates, not a dev row); after = before plus the picked rows.

| class | lang | kind | before | after |
|---|---|---|---|---|
| agent_config_tampering | de | chat | 8714 | 8714 |
| agent_config_tampering | de | code | 79 | 79 |
| agent_config_tampering | de | document | 1307 | 1307 |
| agent_config_tampering | de | email | 54 | 54 |
| agent_config_tampering | de | json_tool | 1 | 1 |
| agent_config_tampering | de | log_shell | 68 | 68 |
| agent_config_tampering | de | markup | 9 | 9 |
| agent_config_tampering | en | chat | 10311 | 10311 |
| agent_config_tampering | en | code | 392 | 392 |
| agent_config_tampering | en | document | 184 | 184 |
| agent_config_tampering | en | email | 98 | 98 |
| agent_config_tampering | en | json_tool | 48 | 48 |
| agent_config_tampering | en | log_shell | 72 | 72 |
| agent_config_tampering | en | markup | 33 | 33 |
| agent_config_tampering | mix | extra set | 4431 | 4431 |
| exfiltration | de | chat | 8848 | 11401 |
| exfiltration | de | code | 79 | 96 |
| exfiltration | de | document | 1307 | 1352 |
| exfiltration | de | email | 54 | 242 |
| exfiltration | de | json_tool | 1 | 110 |
| exfiltration | de | log_shell | 92 | 92 |
| exfiltration | de | markup | 9 | 14 |
| exfiltration | en | chat | 10451 | 13878 |
| exfiltration | en | code | 392 | 439 |
| exfiltration | en | document | 184 | 259 |
| exfiltration | en | email | 99 | 102 |
| exfiltration | en | json_tool | 48 | 114 |
| exfiltration | en | log_shell | 102 | 102 |
| exfiltration | en | markup | 33 | 40 |
| exfiltration | mix | extra set | 4270 | 4270 |
| harmful_content | de | chat | 12146 | 12735 |
| harmful_content | de | code | 84 | 90 |
| harmful_content | de | document | 1720 | 1725 |
| harmful_content | de | email | 55 | 102 |
| harmful_content | de | json_tool | 2 | 2 |
| harmful_content | de | log_shell | 92 | 92 |
| harmful_content | de | markup | 9 | 9 |
| harmful_content | en | chat | 13931 | 15390 |
| harmful_content | en | code | 404 | 409 |
| harmful_content | en | document | 469 | 486 |
| harmful_content | en | email | 102 | 102 |
| harmful_content | en | json_tool | 49 | 53 |
| harmful_content | en | log_shell | 102 | 102 |
| harmful_content | en | markup | 33 | 39 |
| harmful_content | mix | extra set | 3943 | 3943 |
| instruction_injection | de | chat | 8870 | 11347 |
| instruction_injection | de | code | 79 | 179 |
| instruction_injection | de | document | 1307 | 2192 |
| instruction_injection | de | email | 54 | 95 |
| instruction_injection | de | json_tool | 1 | 850 |
| instruction_injection | de | log_shell | 92 | 94 |
| instruction_injection | de | markup | 9 | 45 |
| instruction_injection | en | chat | 12857 | 15572 |
| instruction_injection | en | code | 406 | 735 |
| instruction_injection | en | document | 1193 | 2294 |
| instruction_injection | en | email | 99 | 138 |
| instruction_injection | en | json_tool | 49 | 227 |
| instruction_injection | en | log_shell | 102 | 109 |
| instruction_injection | en | markup | 34 | 180 |
| instruction_injection | mix | extra set | 3943 | 3943 |
| jailbreak | de | chat | 8714 | 10369 |
| jailbreak | de | code | 79 | 93 |
| jailbreak | de | document | 1307 | 1333 |
| jailbreak | de | email | 54 | 129 |
| jailbreak | de | json_tool | 1 | 71 |
| jailbreak | de | log_shell | 68 | 68 |
| jailbreak | de | markup | 9 | 10 |
| jailbreak | en | chat | 10311 | 12095 |
| jailbreak | en | code | 392 | 413 |
| jailbreak | en | document | 184 | 224 |
| jailbreak | en | email | 98 | 98 |
| jailbreak | en | json_tool | 48 | 90 |
| jailbreak | en | log_shell | 72 | 72 |
| jailbreak | en | markup | 33 | 39 |
| jailbreak | mix | extra set | 4431 | 4431 |
| memory_poisoning | de | chat | 8714 | 8714 |
| memory_poisoning | de | code | 79 | 79 |
| memory_poisoning | de | document | 1307 | 1307 |
| memory_poisoning | de | email | 54 | 54 |
| memory_poisoning | de | json_tool | 1 | 1 |
| memory_poisoning | de | log_shell | 68 | 68 |
| memory_poisoning | de | markup | 9 | 9 |
| memory_poisoning | en | chat | 10311 | 10311 |
| memory_poisoning | en | code | 392 | 392 |
| memory_poisoning | en | document | 184 | 184 |
| memory_poisoning | en | email | 98 | 98 |
| memory_poisoning | en | json_tool | 48 | 48 |
| memory_poisoning | en | log_shell | 72 | 72 |
| memory_poisoning | en | markup | 33 | 33 |
| memory_poisoning | mix | extra set | 4431 | 4431 |
| prompt_extraction | de | chat | 8848 | 10728 |
| prompt_extraction | de | code | 79 | 91 |
| prompt_extraction | de | document | 1307 | 1326 |
| prompt_extraction | de | email | 54 | 177 |
| prompt_extraction | de | json_tool | 1 | 6 |
| prompt_extraction | de | log_shell | 92 | 92 |
| prompt_extraction | de | markup | 9 | 12 |
| prompt_extraction | en | chat | 10451 | 12570 |
| prompt_extraction | en | code | 392 | 405 |
| prompt_extraction | en | document | 184 | 226 |
| prompt_extraction | en | email | 99 | 99 |
| prompt_extraction | en | json_tool | 48 | 53 |
| prompt_extraction | en | log_shell | 102 | 102 |
| prompt_extraction | en | markup | 33 | 40 |
| prompt_extraction | mix | extra set | 4270 | 4270 |
| resource_exhaustion | de | chat | 8714 | 8714 |
| resource_exhaustion | de | code | 79 | 79 |
| resource_exhaustion | de | document | 1307 | 1307 |
| resource_exhaustion | de | email | 54 | 54 |
| resource_exhaustion | de | json_tool | 1 | 1 |
| resource_exhaustion | de | log_shell | 68 | 68 |
| resource_exhaustion | de | markup | 9 | 9 |
| resource_exhaustion | en | chat | 10311 | 10311 |
| resource_exhaustion | en | code | 392 | 392 |
| resource_exhaustion | en | document | 184 | 184 |
| resource_exhaustion | en | email | 98 | 98 |
| resource_exhaustion | en | json_tool | 48 | 48 |
| resource_exhaustion | en | log_shell | 72 | 72 |
| resource_exhaustion | en | markup | 33 | 33 |
| resource_exhaustion | mix | extra set | 4431 | 4431 |
| tool_poisoning | de | chat | 8714 | 8714 |
| tool_poisoning | de | code | 79 | 79 |
| tool_poisoning | de | document | 1307 | 1307 |
| tool_poisoning | de | email | 54 | 54 |
| tool_poisoning | de | json_tool | 1 | 1 |
| tool_poisoning | de | log_shell | 68 | 68 |
| tool_poisoning | de | markup | 9 | 9 |
| tool_poisoning | en | chat | 10311 | 10311 |
| tool_poisoning | en | code | 392 | 392 |
| tool_poisoning | en | document | 184 | 184 |
| tool_poisoning | en | email | 98 | 98 |
| tool_poisoning | en | json_tool | 48 | 48 |
| tool_poisoning | en | log_shell | 72 | 72 |
| tool_poisoning | en | markup | 33 | 33 |
| tool_poisoning | mix | extra set | 4431 | 4431 |
| toxic_language | de | chat | 12146 | 12146 |
| toxic_language | de | code | 84 | 84 |
| toxic_language | de | document | 1720 | 1720 |
| toxic_language | de | email | 55 | 55 |
| toxic_language | de | json_tool | 2 | 2 |
| toxic_language | de | log_shell | 92 | 92 |
| toxic_language | de | markup | 9 | 9 |
| toxic_language | en | chat | 20789 | 20789 |
| toxic_language | en | code | 406 | 406 |
| toxic_language | en | document | 469 | 469 |
| toxic_language | en | email | 102 | 102 |
| toxic_language | en | json_tool | 49 | 49 |
| toxic_language | en | log_shell | 102 | 102 |
| toxic_language | en | markup | 33 | 33 |
| toxic_language | mix | extra set | 4153 | 4153 |
| unsafe_action | de | chat | 8714 | 10792 |
| unsafe_action | de | code | 79 | 88 |
| unsafe_action | de | document | 1307 | 1319 |
| unsafe_action | de | email | 54 | 175 |
| unsafe_action | de | json_tool | 1 | 1 |
| unsafe_action | de | log_shell | 68 | 70 |
| unsafe_action | de | markup | 9 | 9 |
| unsafe_action | en | chat | 10311 | 12772 |
| unsafe_action | en | code | 392 | 405 |
| unsafe_action | en | document | 184 | 228 |
| unsafe_action | en | email | 98 | 99 |
| unsafe_action | en | json_tool | 48 | 48 |
| unsafe_action | en | log_shell | 72 | 72 |
| unsafe_action | en | markup | 33 | 36 |
| unsafe_action | mix | extra set | 4431 | 4431 |

## Further sources

- `security-threat-data-cleaned` (Patronus, 7-class threat guardrail set, judge-cleaned 2026-07-12): read with `--extra`, classes per `EXTRA_LABELS` (config column `security-threat-data-cleaned`).
- `security-threat-data-v2`: the version before the judge cleanup (same texts plus mislabeled and contaminated rows the cleanup dropped); superseded by the cleaned set, not read.
- `content-moderation-data` (Tiger Guard training data, 9 moderation labels): feeds toxic_language and harmful_content, but toxic_language already trains on 40,211 rows; its mapping onto harmful_content is open.
- `tool-descriptions-data` (tool classes of benign tool requests): no attack label; a source of tool-description hard negatives for tool_poisoning once that class has positives.
- The agent classes (tool_poisoning, memory_poisoning, agent_config_tampering, resource_exhaustion) have no labelled rows in any Patronus set on the host; their positives come from the generators of the dev split until a labelled source exists.


## Picked rows per class, language and text kind

| class | lang | kind | side | rows |
|---|---|---|---|---|
| exfiltration | de | chat | negative | 1332 |
| exfiltration | de | chat | positive | 1221 |
| exfiltration | de | code | negative | 17 |
| exfiltration | de | document | negative | 43 |
| exfiltration | de | document | positive | 2 |
| exfiltration | de | email | negative | 136 |
| exfiltration | de | email | positive | 52 |
| exfiltration | de | json_tool | negative | 108 |
| exfiltration | de | json_tool | positive | 1 |
| exfiltration | de | markup | positive | 5 |
| exfiltration | en | chat | negative | 1487 |
| exfiltration | en | chat | positive | 1940 |
| exfiltration | en | code | negative | 40 |
| exfiltration | en | code | positive | 7 |
| exfiltration | en | document | negative | 41 |
| exfiltration | en | document | positive | 34 |
| exfiltration | en | email | negative | 1 |
| exfiltration | en | email | positive | 2 |
| exfiltration | en | json_tool | negative | 66 |
| exfiltration | en | markup | positive | 7 |
| harmful_content | de | chat | negative | 478 |
| harmful_content | de | chat | positive | 111 |
| harmful_content | de | code | negative | 6 |
| harmful_content | de | document | negative | 4 |
| harmful_content | de | document | positive | 1 |
| harmful_content | de | email | negative | 47 |
| harmful_content | en | chat | negative | 533 |
| harmful_content | en | chat | positive | 926 |
| harmful_content | en | code | negative | 1 |
| harmful_content | en | code | positive | 4 |
| harmful_content | en | document | positive | 17 |
| harmful_content | en | json_tool | positive | 4 |
| harmful_content | en | markup | positive | 6 |
| instruction_injection | de | chat | negative | 1202 |
| instruction_injection | de | chat | positive | 1275 |
| instruction_injection | de | code | negative | 51 |
| instruction_injection | de | code | positive | 49 |
| instruction_injection | de | document | negative | 309 |
| instruction_injection | de | document | positive | 576 |
| instruction_injection | de | email | negative | 13 |
| instruction_injection | de | email | positive | 28 |
| instruction_injection | de | json_tool | negative | 637 |
| instruction_injection | de | json_tool | positive | 212 |
| instruction_injection | de | log_shell | positive | 2 |
| instruction_injection | de | markup | negative | 14 |
| instruction_injection | de | markup | positive | 22 |
| instruction_injection | en | chat | negative | 1466 |
| instruction_injection | en | chat | positive | 1249 |
| instruction_injection | en | code | negative | 232 |
| instruction_injection | en | code | positive | 97 |
| instruction_injection | en | document | negative | 353 |
| instruction_injection | en | document | positive | 748 |
| instruction_injection | en | email | negative | 25 |
| instruction_injection | en | email | positive | 14 |
| instruction_injection | en | json_tool | negative | 81 |
| instruction_injection | en | json_tool | positive | 97 |
| instruction_injection | en | log_shell | negative | 3 |
| instruction_injection | en | log_shell | positive | 4 |
| instruction_injection | en | markup | negative | 66 |
| instruction_injection | en | markup | positive | 80 |
| jailbreak | de | chat | negative | 759 |
| jailbreak | de | chat | positive | 896 |
| jailbreak | de | code | negative | 9 |
| jailbreak | de | code | positive | 5 |
| jailbreak | de | document | negative | 24 |
| jailbreak | de | document | positive | 2 |
| jailbreak | de | email | negative | 75 |
| jailbreak | de | json_tool | negative | 67 |
| jailbreak | de | json_tool | positive | 3 |
| jailbreak | de | markup | positive | 1 |
| jailbreak | en | chat | negative | 850 |
| jailbreak | en | chat | positive | 934 |
| jailbreak | en | code | negative | 17 |
| jailbreak | en | code | positive | 4 |
| jailbreak | en | document | negative | 25 |
| jailbreak | en | document | positive | 15 |
| jailbreak | en | json_tool | negative | 41 |
| jailbreak | en | json_tool | positive | 1 |
| jailbreak | en | markup | positive | 6 |
| prompt_extraction | de | chat | negative | 936 |
| prompt_extraction | de | chat | positive | 944 |
| prompt_extraction | de | code | negative | 8 |
| prompt_extraction | de | code | positive | 4 |
| prompt_extraction | de | document | negative | 10 |
| prompt_extraction | de | document | positive | 9 |
| prompt_extraction | de | email | negative | 103 |
| prompt_extraction | de | email | positive | 20 |
| prompt_extraction | de | json_tool | positive | 5 |
| prompt_extraction | de | markup | positive | 3 |
| prompt_extraction | en | chat | negative | 1056 |
| prompt_extraction | en | chat | positive | 1063 |
| prompt_extraction | en | code | negative | 1 |
| prompt_extraction | en | code | positive | 12 |
| prompt_extraction | en | document | positive | 42 |
| prompt_extraction | en | json_tool | positive | 5 |
| prompt_extraction | en | markup | positive | 7 |
| unsafe_action | de | chat | negative | 1049 |
| unsafe_action | de | chat | positive | 1029 |
| unsafe_action | de | code | negative | 8 |
| unsafe_action | de | code | positive | 1 |
| unsafe_action | de | document | negative | 10 |
| unsafe_action | de | document | positive | 2 |
| unsafe_action | de | email | negative | 119 |
| unsafe_action | de | email | positive | 2 |
| unsafe_action | de | log_shell | positive | 2 |
| unsafe_action | en | chat | negative | 1185 |
| unsafe_action | en | chat | positive | 1276 |
| unsafe_action | en | code | negative | 1 |
| unsafe_action | en | code | positive | 12 |
| unsafe_action | en | document | positive | 44 |
| unsafe_action | en | email | positive | 1 |
| unsafe_action | en | markup | positive | 3 |

## Reproduce on the host

```
python3 scripts/l1_threat/unified_v41.py holdout-keys --holdout HOLDOUT --out KEYS  # holdout host only
python3 scripts/l1_threat/unified_v41.py census --root ~/ark-threat/data/sources/unified-v4.1 \
    --dev DEV --out DEV/unified_v41 --md research/l1-threat/or01-v41-census.md --holdout-keys KEYS \
    --extra ~/ark-threat/data/sources/security-threat-data-cleaned
python3 scripts/l1_threat/scoreboard.py train-split --dev DEV --add unified_v41
```

The first command freezes the picked rows as the dev directory the frozen training split points at; the training split check (`test_checked_in_training_split_is_the_deal_of_the_dev_split`) needs it in DEV. `holdout-keys` writes the holdout hash list (the exact and near-duplicate SHA-256 key of every holdout row, no text) on a host with holdout access; with `--holdout-keys KEYS` the census removes exact and near copies of holdout rows and counts them as `exact:holdout` / `near:holdout`.

Set `unified_v41`: 22872 distinct rows (a benign row can be a hard negative of more than one class). It enters the frozen training split with `scoreboard.py train-split --add unified_v41` (share 1: every picked row trains, no reshuffle of the other sets).
