# 🛡️ Vigil: retrain the model yourself

> **What you will do:** run Vigil on your own laptop, label some alerts as an analyst, then log in as the **ML Engineer** and retrain the model from those labels. About **45 minutes** the first time. The retrain itself takes about **1 minute**.
>
> **Works on:** 🍎 **Mac** (Terminal) and 🪟 **Windows** (PowerShell). Every command is shown for both.

> [!IMPORTANT]
> A retrain **can change the model files** in `ml/models`. **Step 6 makes a backup first. Do not skip it.** Never commit anything under `ml/models`.

---

## 📋 What you need

| | Needed | Check it with |
|---|---|---|
| ✅ | **Python 3.12** | Mac: `python3 --version` · Windows: `python --version` |
| ✅ | **Node.js** (current LTS) | `node --version` |
| ✅ | **Docker Desktop**, *open and running* | `docker --version` |
| ✅ | **Git** | `git --version` |
| ✅ | **About 3 GB free disk** and **2 GB free memory** | The dataset is 844 MB, the zip is 286 MB, training needs memory |
| ✅ | **The dataset zip** | Link in Step 2 |

---

## 🖥️ How many terminals? **Four**

Open them one at a time as the steps tell you. Keep them open until Step 12.

| # | Name | What it does | Stays open? |
|---|---|---|---|
| **T1** | **Backend** | Runs the server (and does the retraining) | ✅ Until Step 12 |
| **T2** | **Frontend** | Runs the website | ✅ Until Step 12 |
| **T3** | **Sensor** | Sends made-up network traffic so alerts appear | ⏹️ Stop it after Step 8 |
| **T4** | **Commands** | One-off commands (backup, accounts, database) | ✅ Reuse it |

**You also need two browser windows:** a **normal window** for the customer account and a **Private/Incognito window** for the ML Engineer account. That way you never have to log out and in again.

**How to open a new terminal tab**

- 🍎 **Mac:** in Terminal press **⌘ Cmd + T**.
- 🪟 **Windows:** open **Windows Terminal** or **PowerShell** (press the Windows key, type *PowerShell*, press Enter). In Windows Terminal press **Ctrl + Shift + T** for a new tab. Use **PowerShell**, *not* Command Prompt.

**Every new terminal starts in the wrong folder.** The first thing you do in each one is go to the project:

| 🍎 Mac | 🪟 Windows |
|---|---|
| `cd ~/hitl-ids` | `cd $HOME\hitl-ids` |

---

## Step 1 · Get the code *(T4)*

Open **T4**, then:

```
cd ~
git clone https://github.com/tytytytytyy/FYP-26-S4-17.git hitl-ids
cd hitl-ids
git checkout main
git pull
```

On Windows, use `cd $HOME` instead of `cd ~`. If you already have the project, skip the clone line and just run `cd` into it, `git checkout main` and `git pull`.

> ✅ **Expected:** `git pull` says *Already up to date* or lists some updated files.

---

## Step 2 · Get the dataset *(T4)*

The training data is the public **CIC-IDS2017** dataset. It is **too big for GitHub** (files over 100 MB are rejected), so it is shared outside git.

1. **Download** `CIC-IDS2017-MachineLearningCVE.zip` from the team's Drive folder:
   👉 **https://drive.google.com/drive/folders/1d4hvQjvQGbT3uOZ-AK2o-NMUeopDBhXy**
   *(Or get `MachineLearningCSV.zip` from the official page, https://www.unb.ca/cic/datasets/ids-2017.html, and cite the paper if you use it. If your antivirus blocks the Drive download, use this one. It is the same data. In the unzip line below, use the file name you downloaded.)*
2. The zip lands in your **Downloads** folder. In **T4**, from the project folder, make the folder and unzip:

| 🍎 Mac | 🪟 Windows |
|---|---|
| `mkdir -p ml/data/cic2017` | `mkdir ml\data\cic2017` |
| `unzip ~/Downloads/CIC-IDS2017-MachineLearningCVE.zip -d ml/data/cic2017` | `Expand-Archive "$HOME\Downloads\CIC-IDS2017-MachineLearningCVE.zip" -DestinationPath ml\data\cic2017` |

3. **Check the files are there.** You must see **8 `.csv` files** inside `MachineLearningCVE`:

| 🍎 Mac | 🪟 Windows |
|---|---|
| `ls ml/data/cic2017/MachineLearningCVE` | `dir ml\data\cic2017\MachineLearningCVE` |

4. **Check they are the exact same files.** Retraining rebuilds the *held-back test set* from these files and **stops with an error if it differs** from the one the current model used. Compare the **first 16 characters** of each result:

| 🍎 Mac | 🪟 Windows |
|---|---|
| `cd ml/data/cic2017/MachineLearningCVE` then `shasum -a 256 *.csv` | `cd ml\data\cic2017\MachineLearningCVE` then `Get-FileHash *.csv -Algorithm SHA256` |

| File | Starts with |
|---|---|
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | `6ff1580f5f81c0ae` |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | `ca1824c51bfbb7b3` |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | `53a41c24d570ea83` |
| `Monday-WorkingHours.pcap_ISCX.csv` | `852c4beb34eda186` |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | `6bcda3857c250467` |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | `d67066211fb1689c` |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | `52b8692ae8c7d2ed` |
| `Wednesday-workingHours.pcap_ISCX.csv` | `893c27dc968bf7a8` |

Windows prints the hash in capitals. Ignore capitals when you compare.

Then go back to the project folder with the `cd` line from the table above.

---

## Step 3 · Settings and database *(T4)*

1. **Start Docker Desktop** and wait until it says it is running.
2. In **T4**, from the project folder:

| 🍎 Mac | 🪟 Windows |
|---|---|
| `cp .env.example .env` | `copy .env.example .env` |

3. Start the database (the same on both):

```
docker compose up -d db
```

> ✅ **Expected:** it says the `db` container is *Started* (or *Running*).
>
> ⚠️ **"port is already allocated" for 5432?** Another Postgres is already running on your laptop. Stop it, or ask the team for a local `docker-compose.override.yml`.

> [!WARNING]
> **Never commit `.env`.** It is already in `.gitignore`. Leave it that way.

---

## Step 4 · Start the backend *(T1)*

Open a **new terminal tab (T1)**, go to the project folder, then run the lines for your computer. **This terminal must stay open and must be started from the `backend` folder** because the retraining finds the dataset with a path that starts there.

| 🍎 Mac | 🪟 Windows |
|---|---|
| `cd backend` | `cd backend` |
| `python3 -m venv .venv` | `python -m venv .venv` |
| `source .venv/bin/activate` | `.venv\Scripts\Activate.ps1` |
| `pip install -r requirements.txt` | `pip install -r requirements.txt` |

> 🪟 **Windows says "running scripts is disabled"?** Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then run the `Activate.ps1` line again. This only affects that one window.

Your prompt should now start with `(.venv)`.

**Check no old settings are lurking** in this terminal. *No output means good.*

| 🍎 Mac | 🪟 Windows |
|---|---|
| `env \| grep -E "ML_\|DATABASE"` | `Get-ChildItem Env: \| Where-Object { $_.Name -match "ML_\|DATABASE" }` |

If it prints `ML_MODELS_DIR`, remove it: Mac `unset ML_MODELS_DIR` · Windows `Remove-Item Env:ML_MODELS_DIR`.

Then create the tables and start the server (the same on both):

```
python -m app.init_db
uvicorn app.main:app --reload
```

> ✅ **Expected:** the last line says `Uvicorn running on http://127.0.0.1:8000`. Open http://localhost:8000/docs in a browser. You should see the API page.

---

## Step 5 · Start the website *(T2)*

Open **another new tab (T2)**, go to the project folder, then:

```
cd frontend
npm install
npm run dev
```

> ✅ **Expected:** it prints `http://localhost:5173`. Open it. You see the Vigil login page.

---

## Step 6 · 💾 Back up the models *(T4)*

Go to **T4** (project folder):

| 🍎 Mac | 🪟 Windows |
|---|---|
| `cp -R ml/models ~/Downloads/ml-models-backup` | `Copy-Item -Recurse ml\models "$HOME\Downloads\ml-models-backup"` |

> ✅ **Expected:** a folder `ml-models-backup` in Downloads with 4 files (`classifier.joblib`, `anomaly_detector.joblib`, `holdout.joblib`, `baseline_metrics.json`) and a `versions` folder.

> [!NOTE]
> Three of those files (`classifier.joblib`, `anomaly_detector.joblib` and `baseline_metrics.json`) are tracked by git. If a retrain replaces them, `git status` shows them as modified. **Do not commit them.** To put the originals back: `git checkout -- ml/models`.

---

## Step 7 · Create the ML Engineer account *(T4)*

Staff accounts cannot sign up on the website, so you create one from the terminal.

1. In **T4**, from the project folder, go to `backend` and switch on the virtual environment:

| 🍎 Mac | 🪟 Windows |
|---|---|
| `cd backend` | `cd backend` |
| `source .venv/bin/activate` | `.venv\Scripts\Activate.ps1` |

2. Create the account (the same on both). It asks for a password **twice** and shows nothing as you type:

```
python -m app.create_admin --name "ML Test" --email ml@vigil.dev
```

> ✅ **Expected:** `Admin ml@vigil.dev created.`

3. Go back to the project folder (`cd ..`).
4. Open a **Private/Incognito window** *(Mac: ⌘ Shift N in Chrome · Windows: Ctrl Shift N)* and go to http://localhost:5173. **Log in** as `ml@vigil.dev`.
5. Open **User Accounts** in the sidebar, open **your own account** (*View user*), choose **Change role**, pick **ML Engineer**, and enter your password to confirm.
6. **Log out and log in again.** The sidebar now says **ML ENGINEER** with *Models and Retraining*. Leave this window open.

---

## Step 8 · Make some alerts *(normal browser window + T3)*

Retraining learns from alerts that analysts have labelled, so you first need alerts.

**In your normal browser window:**

1. Go to http://localhost:5173/signup and **sign up** with a *different* email (for example `analyst@vigil.dev`).
2. **Emails are not really sent.** The verify link is **printed in T1** (the backend terminal). Copy it, open it in the browser, then **log in**.
3. Click **Sensors** in the sidebar, then click **Connect Sensor**. Type a name (for example `Lab VM`) and click **Get Sensor Key**.

<p align="center">
  <img src="images/retraining/connect-sensor-name.png" alt="The Connect a sensor page with a Sensor name box and a Get Sensor Key button" width="85%"><br>
  <i>Step 1 of <b>Connect a sensor</b>: name it, then click <b>Get Sensor Key</b>.</i>
</p>

4. The page now shows the lines for your `sensor/.env` file. **Copy them with the Copy button.** **The key is shown only once.**

<p align="center">
  <img src="images/retraining/connect-sensor-key.png" alt="The Connect a sensor page showing the three lines to copy: BACKEND_URL, SENSOR_KEY (hidden in this screenshot) and SENSOR_INTERFACE" width="85%"><br>
  <i>The three lines to copy. The <code>SENSOR_KEY</code> is hidden in this screenshot. Yours shows the real key.</i>
</p>

> [!NOTE]
> This guide uses the **made-up traffic** sensor, so ignore the `SENSOR_INTERFACE` line and the `sudo` command on that page. They are for a real Ubuntu sensor.

> [!WARNING]
> **Never paste a sensor key into chat, GitHub or a screenshot.** If you do, delete the sensor and make a new one.

**In T3 (a new tab, project folder):**

| 🍎 Mac | 🪟 Windows |
|---|---|
| `cd sensor` | `cd sensor` |
| `python3 -m venv .venv` | `python -m venv .venv` |
| `source .venv/bin/activate` | `.venv\Scripts\Activate.ps1` |
| `pip install -r requirements.txt` | `pip install -r requirements.txt` |
| `cp .env.example .env` | `copy .env.example .env` |
| `open -e .env` | `notepad .env` |

In the file that opens, set these two lines (use your key from step 4 above), **save**, and close it:

```
BACKEND_URL=http://localhost:8000
SENSOR_KEY=<paste your key here>
```

Start the test sensor. It sends **made-up** traffic, so it works on any laptop:

```
python sensor.py --fake
```

> ✅ **Expected:** the website's **Sensors** page shows your sensor **Online**, and the **Dashboard** shows flows per second.

<p align="center">
  <img src="images/retraining/sensors-online.png" alt="The Sensors page listing one sensor, Lab VM, with the status Online and a recent heartbeat" width="85%"><br>
  <i>The <b>Sensors</b> page once the sensor is running: status <b>Online</b>, with a recent <b>Last heartbeat</b>.</i>
</p>

Now open **Alert Queue** and wait a couple of minutes.

<p align="center">
  <img src="images/retraining/alert-queue.png" alt="The Alert Queue page listing open alerts with severity, category, source IP and status" width="85%"><br>
  <i>The <b>Alert Queue</b>. Each row is one alert. Click the <b>#ID</b> to open it.</i>
</p>

> [!NOTE]
> The test sensor sends random traffic, so **how many alerts you get varies**. You need **at least 8**. If the queue is still empty after about 3 minutes, tell the team before going further. **These flows are made up, so do not judge the model from them.**

When you have 8 or more alerts, **stop the sensor**: click T3 and press **Ctrl + C**.

---

## Step 9 · ✅ Turn on "model improvement" for the workspace *(T4)*

Only workspaces that **opted in** have their labels used for retraining. There is **no button for this yet**, so you switch it on in the database. In **T4**, from the project folder (the same on both):

```
docker compose exec db psql -U hitl -d hitl -c "UPDATE workspaces SET model_improvement_opt_in = true;"
```

> ✅ **Expected:** it prints `UPDATE 1` (or a bigger number).

---

## Step 10 · 🏷️ Label at least 8 alerts *(normal browser window)*

Closing an alert with a **disposition** is how you label it. Do this for **8 alerts**, with a **mix of all three**:

| Label | Use it when | Do about |
|---|---|---|
| 🔴 **True Positive** | A real attack or threat | **3** |
| 🔵 **Benign Positive** | Unusual but expected (for example a scheduled scan) | **3** |
| ⚪ **False Positive** | Normal traffic the model flagged by mistake | **2** |

*(The label meanings come from the page itself.)*

**For each alert:**

1. In **Alert Queue**, click the alert's **#ID**.
2. Click **Close with disposition**.

<p align="center">
  <img src="images/retraining/alert-detail.png" alt="An alert's detail page with the Actions panel and the Close with disposition button" width="85%"><br>
  <i>The alert page. <b>Close with disposition</b> is in the <b>Actions</b> panel on the right.</i>
</p>

3. Pick **True Positive**, **Benign Positive** or **False Positive**, type any **reason**, and click **Confirm**.

<p align="center">
  <img src="images/retraining/close-dialog.png" alt="The Close alert dialog with the three dispositions and a reason box" width="70%"><br>
  <i>The <b>Close alert</b> dialog.</i>
</p>

> ✅ **Expected:** a green banner says *Alert closed as …* and the alert's status becomes **Closed**.

Go to the next alert in the queue and repeat until you have closed 8.

---

## Step 11 · 🚀 Retrain *(the Private window)*

1. In the **Private window** (the ML Engineer), open http://localhost:5173/ml/models.
2. **Refresh the page** (⌘ R on Mac, Ctrl R on Windows). The three boxes should now add up to **8 accepted labels**, for example **3 / 3 / 2**.

<p align="center">
  <img src="images/retraining/ml-page-ready.png" alt="The Models and Retraining page with 3 True Positive, 3 Benign Positive and 2 False Positive labels and the Start Retraining button" width="85%"><br>
  <i><b>Models and Retraining</b>, ready to go. Leave both date boxes empty to use every label.</i>
</p>

> ⚠️ **Boxes show 0?** Step 9 did not apply, or you closed the alerts in a different workspace. Click **Start Retraining** anyway: it is safe and just says there are no labels.

3. **Leave both date boxes empty.**
4. Click **Start Retraining**. A box asks **Retrain with N new labels?** and lists the count for each label. Click **Confirm**.
5. **Wait about 1 to 2 minutes.** Training runs inside the backend, so **do not close T1**. The page updates when it finishes.
6. Read **Latest retraining run**:

<p align="center">
  <img src="images/retraining/retrain-result.png" alt="The Latest retraining run panel showing a Held result comparing the new version v2 with v1" width="95%"><br>
  <i>An example result: <b>Held</b>, because the new version did not beat the old one on every score.</i>
</p>

| Result | What it means | What you do |
|---|---|---|
| 🟢 **Passed gate** | No score got worse and at least one improved, so the new model was released | **Restart T1** (Step 12) so the backend loads it |
| 🟡 **Held** | The new version failed the safety gate. **Nothing changed.** | Nothing. The old model is still live |
| ⚪ **No change** | The new version was no different | Nothing |

**The gate in one line:** the new model is tested on a fixed held-back test set and is released **only if no score gets worse and at least one improves.**

---

## Step 12 · 🧹 Finish and clean up

**If the result was Passed gate**, restart the backend so it loads the new model: click **T1**, press **Ctrl + C**, then press the **↑ Up arrow** and **Enter** to run `uvicorn app.main:app --reload` again.

**To put the original model back** (any result): Mac `cp -R ~/Downloads/ml-models-backup/. ml/models/` · Windows `Copy-Item -Recurse -Force "$HOME\Downloads\ml-models-backup\*" ml\models\`, then restart T1.

**To stop everything:**

1. **T3** (sensor): already stopped in Step 8.
2. **T2** (website) and **T1** (backend): click each and press **Ctrl + C**.
3. In **T4**: `docker compose stop db`
4. **Delete the sensor** so its key stops working. In the normal browser window, go to **Sensors** and click your sensor's name. Click **Delete Sensor**, then **Delete Sensor** again in the box.

<p align="center">
  <img src="images/retraining/sensor-details.png" alt="The sensor details page with a Sensor name box, a Save Name button and a red Delete Sensor button" width="85%"><br>
  <i>The sensor page. <b>Delete Sensor</b> is at the bottom right of <b>Manage</b>.</i>
</p>

<p align="center">
  <img src="images/retraining/delete-sensor-dialog.png" alt="The Delete sensor confirmation box saying its key stops working at once and its alerts stay in the queue" width="85%"><br>
  <i>Confirm. The key stops working at once. Alerts it already raised stay in the queue.</i>
</p>

> [!CAUTION]
> Before any `git commit`, run `git status`. You must **not** see `.env`, `ml/models/...`, or the dataset in the list.

---

## 🧯 If something goes wrong

| What you see | Why | Fix |
|---|---|---|
| Boxes show **0** labels | Opt-in not applied, or alerts closed in another workspace | Redo **Step 9**, refresh the page |
| **Start Retraining** says there are no labels | Same as above (the server stops before training) | Redo **Step 9** and **Step 10** |
| A *held-back set* or *fingerprint* error | Your CSVs differ from the team's | Redo the **checksum check** in Step 2 |
| *Data folder not found* | Wrong path, or T1 was not started in `backend` | Check Step 2, stop T1, then redo **Step 4** from `cd backend` |
| `404 No model has been trained yet` | An old `ML_MODELS_DIR` is set in T1 | Remove it (Step 4), restart T1 |
| `Unauthorized (401)` on the `/docs` page | You are not logged in there | Click **Authorize** on the page first |
| Alert Queue stays empty | The made-up traffic raised no alerts | Wait longer, then tell the team |
| `pip` or `npm` fails | Wrong Python or Node version | Check *What you need* |
| Docker error | Docker Desktop is not open | Open it, wait, run the command again |

---

## 📊 What the first run gave (9 Dec 2026)

*8 labels: 3 True Positive, 3 Benign Positive, 2 False Positive. Result: **Held**.*

| Score | New (v2) | Current (v1) |
|---|---|---|
| Precision | 0.9696 | 0.9715 |
| Recall | 0.9955 | 0.9956 |
| F1 | 0.9824 | 0.9834 |
| False-positive rate | 0.0056 | 0.0053 |

*It improved on DDoS, SSH-Patator and Web Attack - Brute Force, but got worse on Bot and Infiltration, so the gate held it.* **Eight labels is far too few to judge a model by**, so a different result on your laptop is normal.

---

<sub>📌 Dataset: CIC-IDS2017, Canadian Institute for Cybersecurity, University of New Brunswick. Cite *Sharafaldin, Lashkari, Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018*.</sub>
