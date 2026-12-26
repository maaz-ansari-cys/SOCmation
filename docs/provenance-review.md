# Dataset and model provenance

## Training data

The three models were trained on the AIT Alert Data Set (AIT-ADS), a public collection of Wazuh alerts
produced in a set of attack scenarios. SOCmation does **not** redistribute the dataset: no raw dataset files,
derived training splits, training notebook, notebook outputs or evaluation results are part of this repository
or of the SOCmation Docker image. Obtain the dataset from its publisher and follow its licence if you need it.

## Trained models

| File | Role |
|---|---|
| `models/logistic_regression_final.joblib` | primary model |
| `models/decision_tree_final.joblib` | secondary model (agreement) |
| `models/random_forest_final.joblib` | secondary model (agreement) |

**Decision:** the project owner, Maaz Ansari, has confirmed that redistributing these three trained models with
SOCmation is permitted. They are included in the repository and in the Docker image because the application
needs them at run time.

What the models contain: fitted scikit-learn pipelines (scikit-learn 1.6.1) with their encoders. The encoders
hold the training vocabulary of six alert fields (31 rule IDs, 22 rule-group lists, 12 decoders, 59 event
names, 8 protocols), not alert records.

SOCmation verifies each file's SHA-256 against `config/socmation.yaml` before loading it and never retrains or
modifies it. Model output is a dataset-informed classification, not a verdict: it reflects the training
scenarios and has not been validated on other environments.
