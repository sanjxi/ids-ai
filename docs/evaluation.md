# Transfer evaluation on CSE-CIC-IDS2018

On 65,126 labeled flows from 20 February 2018, the calibrated classifier detected 3,357 of 4,642 DDoS flows. It missed 1,285. The earlier classifier detected 631. False alarms across all attack labels increased from 876 to 1,462 out of 60,484 benign flows.

| Model | Class | Support | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: |
| Previous XGBoost | BENIGN | 60,484 | 0.9489 | 0.9855 | 0.9668 |
| Previous XGBoost | DDoS | 4,642 | 1.0000 | 0.1359 | 0.2393 |
| Calibrated XGBoost | BENIGN | 60,484 | 0.9800 | 0.9758 | 0.9779 |
| Calibrated XGBoost | DDoS | 4,642 | 1.0000 | 0.7232 | 0.8394 |

Macro-F1 over the two labels present rose from **0.6031 to 0.9086**. The other seven classes have zero support. Predictions of those classes count as errors. This sample cannot establish performance on Web Attack, on other days or on live Wi-Fi. The two CIC datasets share a flow-meter lineage.

## Methods

The source is the [CSE-CIC-IDS2018 dataset by CSE and UNB](https://www.unb.ca/cic/datasets/ids-2018.html) on the [AWS Open Data Registry](https://registry.opendata.aws/cse-cic-ids2018/). The [February 20 export](https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv) includes both ports required for service-side orientation. The mapper rejects missing columns. It converts microseconds to seconds, uses payload lengths in bytes and preserves numeric IP protocols. The two labels are Benign and the HTTP LOIC DDoS class.

The sample takes 32 one-MiB ranges evenly spaced by byte offset across the 4,054,925,350-byte CSV, with boundary fragments removed. Sampling by file position can overrepresent correlated bursts. The resulting CSV SHA-256 is `f135cb5632c9ff6ed15a073c6b7ed6fe978c06abbc49cbb456193bd2603e8699`. There were no exact duplicate or invalid records. The evaluation uses the frozen classifier and its saved decision policy without fitting, calibration or threshold changes on 2018 data. The comparison includes the change of estimator as well as calibration. It excludes header rules and manual correlations.

## Confusion counts for the calibrated classifier

| Actual | BENIGN | Botnet | Brute Force | DDoS | DoS | Infiltration | Other | Port Scan | Web Attack |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| BENIGN | 59022 | 119 | 17 | 0 | 1266 | 0 | 0 | 60 | 0 |
| DDoS | 1202 | 0 | 0 | 3357 | 83 | 0 | 0 | 0 | 0 |

## Reproduce from the project root

```sh
python -m ml.training.prepare_cicids2018 --sample --sha256 6353a0708d759fedd5850450a57d10143395f8e116e91eaf11d4ce23448f37c6
```

Use `--csv path/to/sample.csv` instead of `--sample` to reuse a local copy. To reproduce the previous model's result, supply `--model` pointing to the original artifact from commit `bf7f002` and use SHA-256 `3ca48c8a788b8f04a4ebb33c7e9801ac3a3a54fb317d63aef7cd62323ab7d8e9`. Only use trusted joblib files and independently verified digests.
