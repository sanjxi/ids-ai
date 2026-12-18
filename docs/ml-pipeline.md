# Capture model training

Use the eight labeled flow Parquets under `traffic_labels` from the [recorded CIC-IDS2017 revision](https://huggingface.co/datasets/bvsam/cic-ids-2017/tree/70bac6246d99cf046186a02e1cce6883e2ffe7ea/traffic_labels). Keep them alone in the input directory. The reduced MachineLearningCSV export lacks required columns. The synthetic generator is separate from these results.

## Reproduce

Run in a disposable checkout with the [development dependencies](../README.md#run-locally) installed. A passing training run publishes its candidate **even when `--report` is provided**. Keep an independent copy of the current trusted artifacts.

```powershell
.\backend\.venv\Scripts\python.exe -m pip install pyarrow
.\backend\.venv\Scripts\python.exe -m ml.training.prepare_cicids C:\data\traffic_labels --split-by time --capture-v2 --fraction 0.20 --enrich-training --output backend\datasets\cicids2017-capture.csv
.\backend\.venv\Scripts\python.exe -m ml.training.train --dataset backend\datasets\cicids2017-capture.csv --report backend\datasets\candidate-results.json
$env:CICIDS_EVALUATION_CSV = (Resolve-Path backend\datasets\cicids2017-capture.csv).Path
.\backend\.venv\Scripts\python.exe -m pytest -q tests
```

The mapper converts durations to seconds, removes invalid records, deduplicates measurements and excludes flows crossing a five-minute boundary. A stable hash assigns windows to partitions. Training uses seed 42 and retains extra Web Attack, Botnet, Brute Force, Infiltration and Other examples. Validation and test use whole eligible windows.

## Features and model selection

The 18 ordered `cic-payload-v2` inputs comprise duration, numeric protocol, lower port, first TCP window, maximum and minimum packet gaps, and six measurements per direction. Each direction contributes packet count, total payload bytes, maximum, minimum and sample standard deviation of payload length, and span. The lower port defines the service side. Equal ports use symmetric pairs. The separate 24 wire fields support legacy models, header rules and exports.

Candidate selection maximizes the mean of validation macro-F1 and Web Attack F1. One-vs-rest isotonic regression uses the validation split only. Labels with fewer than 20 positives or negatives retain an identity map and 0.5 threshold. Scores are normalized and the per-class operating points maximize validation F1. The largest qualifying probability wins, with overall argmax as fallback. An additional validation threshold handles Web Attack decisions up to three seconds.

The test split provides the confusion matrix, per-class support, precision-recall curves and [deployment checks](../README.md#training-data-and-deployment-checks). A class without true examples does not enter macro-F1. Alerts can also come from rules, which are outside this benchmark. [The transfer evaluation](evaluation.md) uses a frozen model and a separate dataset.

After approved retraining, publish the updated artifacts with the external manifest digest. Restart the native API or rebuild the backend image to pick up the new trust pin. Confirm `model_loaded` is true and `degraded` is false.
