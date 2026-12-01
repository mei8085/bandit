from datasets import load_dataset
from huggingface_hub import hf_hub_download, snapshot_download
from transformers import AutoModel, AutoTokenizer, pipeline

# ===========================================================================
# UNSAFE USAGE - version pinning missing or floating (B615)
#
# Every call below downloads from the Hugging Face Hub without a literal
# immutable commit revision.  Severity: Medium, Confidence: High.
# ===========================================================================

# AutoModel (Model Loading)

# Example #1: No revision (defaults to floating 'main')
unsafe_model_no_revision = AutoModel.from_pretrained("org/model_name")

# Example #2: Floating revision: 'main'
unsafe_model_main = AutoModel.from_pretrained(
    "org/model_name",
    revision="main",
)

# Example #3: Floating tag revision: 'v1.0.0'
unsafe_model_tag = AutoModel.from_pretrained(
    "org/model_name",
    revision="v1.0.0",
)


# AutoTokenizer (Tokenizer Loading)

# Example #4: No revision
unsafe_tokenizer_no_revision = AutoTokenizer.from_pretrained("org/model_name")

# Example #5: Floating revision: 'main'
unsafe_tokenizer_main = AutoTokenizer.from_pretrained(
    "org/model_name",
    revision="main",
)

# Example #6: Floating tag revision: 'v1.0.0'
unsafe_tokenizer_tag = AutoTokenizer.from_pretrained(
    "org/model_name",
    revision="v1.0.0",
)


# load_dataset (Dataset Loading)

# Example #7: No revision
unsafe_dataset_no_revision = load_dataset("org_dataset")

# Example #8: Floating revision: 'main'
unsafe_dataset_main = load_dataset("org_dataset", revision="main")

# Example #9: Floating tag revision: 'v1.0.0'
unsafe_dataset_tag = load_dataset("org_dataset", revision="v1.0.0")


# hf_hub_download (File Download)

# Example #10: No revision
unsafe_file_no_revision = hf_hub_download(
    repo_id="org/model_name",
    filename="config.json",
)

# Example #11: Floating revision: 'main'
unsafe_file_main = hf_hub_download(
    repo_id="org/model_name",
    filename="config.json",
    revision="main",
)

# Example #12: Floating tag revision: 'v1.0.0'
unsafe_file_tag = hf_hub_download(
    repo_id="org/model_name",
    filename="config.json",
    revision="v1.0.0",
)


# snapshot_download (Repo Snapshot)

# Example #13: No revision
unsafe_snapshot_no_revision = snapshot_download(repo_id="org/model_name")

# Example #14: Floating revision: 'main'
unsafe_snapshot_main = snapshot_download(
    repo_id="org/model_name",
    revision="main",
)

# Example #15: Floating tag revision: 'v1.0.0'
unsafe_snapshot_tag = snapshot_download(
    repo_id="org/model_name",
    revision="v1.0.0",
)


# ===========================================================================
# UNSAFE USAGE - the remote-code-execution trust basis (trust_remote_code)
#
# trust_remote_code=True permits execution of code shipped in the downloaded
# repository.  Together with an unpinned revision this is the worst case
# (Severity: High, Confidence: High).  With a pinned commit the version is
# fixed but repository code still runs (Severity: Medium, Confidence: High).
# A dynamic trust_remote_code value cannot be resolved (Confidence: Medium).
# ===========================================================================

# Example #16: Remote code enabled, no revision pin -> High / High
unsafe_trust_no_pin = AutoModel.from_pretrained(
    "org/model_name",
    trust_remote_code=True,
)

# Example #17: Remote code enabled on floating 'main' -> High / High
unsafe_trust_main = AutoModel.from_pretrained(
    "org/model_name",
    revision="main",
    trust_remote_code=True,
)

# Example #18: Remote code enabled behind a pinned commit -> Medium / High
unsafe_trust_pinned = AutoModel.from_pretrained(
    "org/model_name",
    revision="5d0f2e8a7f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
    trust_remote_code=True,
)

# Example #19: Remote code explicitly disabled but revision unpinned
# -> Medium / High (the pinning basis is still missing)
unsafe_trust_false_unpinned = AutoModel.from_pretrained(
    "org/model_name",
    trust_remote_code=False,
)

# Example #20: Dynamic trust_remote_code value -> Medium / Medium
TRUST_REMOTE_CODE = True
unsafe_trust_dynamic = AutoModel.from_pretrained(
    "org/model_name",
    trust_remote_code=TRUST_REMOTE_CODE,
)

# Example #21: pipeline entry point with remote code and no pin
# -> High / High (same semantics as from_pretrained)
unsafe_pipeline_trust = pipeline(
    "text-generation",
    model="org/model_name",
    trust_remote_code=True,
)

# Example #22: pipeline entry point without a revision -> Medium / High
unsafe_pipeline_no_revision = pipeline(
    "text-generation",
    model="org/model_name",
)

# Example #23: load_dataset with remote code and no pin -> High / High
unsafe_dataset_trust = load_dataset(
    "org_dataset",
    trust_remote_code=True,
)


# ===========================================================================
# UNRESOLVABLE REFERENCES - a variable/subscript/call revision is a mutable
# reference and never automatically receives the immutable-commit guarantee.
# These are reported at Severity: Medium, Confidence: Medium (except the
# last one, where trust_remote_code=True is known and the pin is not).
# ===========================================================================


def resolve_revision():
    # The revision is resolved at runtime (for example from configuration),
    # so the static analyzer only sees a call expression.
    return None


some_revision_reference = resolve_revision()

# Example #24: Revision passed as a variable whose visible value looks like
# a short commit hash; the reference itself is dynamic -> Medium / Medium
MODEL_REVISION = "548fc3543a"
unsafe_variable_revision = AutoModel.from_pretrained(
    "org/model_name",
    revision=MODEL_REVISION,
)

# Example #25: Revision from a dict/subscript access -> Medium / Medium
config = {"revision": "abc1234567"}
unsafe_subscript_revision = AutoModel.from_pretrained(
    "org/model_name",
    revision=config["revision"],
)

# Example #26: Revision returned by a function call -> Medium / Medium
unsafe_call_revision = AutoModel.from_pretrained(
    "org/model_name",
    revision=resolve_revision(),
)

# Example #27: Variable bound to a floating branch name -> Medium / Medium
FLOATING_REVISION = "main"
unsafe_variable_floating_revision = AutoModel.from_pretrained(
    "org/model_name",
    revision=FLOATING_REVISION,
)

# Example #28: Dynamic revision plus known trust_remote_code=True
# -> Severity: High, Confidence: Medium
unsafe_dynamic_revision_trust = AutoModel.from_pretrained(
    "org/model_name",
    revision=some_revision_reference,
    trust_remote_code=True,
)


# -------------------------------
# SAFE USAGE
# -------------------------------

# AutoModel: literal pinned commit hash (full SHA-1)

# Example #29: Pinned commit hash
safe_model_commit = AutoModel.from_pretrained(
    "org/model_name",
    revision="5d0f2e8a7f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
)

# Example #30: Pinned commit hash with remote code explicitly disabled
safe_model_commit_trust_off = AutoModel.from_pretrained(
    "org/model_name",
    revision="5d0f2e8a7f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
    trust_remote_code=False,
)

# Example #31: Local model directories are not remote downloads
safe_model_local = AutoModel.from_pretrained("./local_model")
safe_model_local_abs = AutoModel.from_pretrained("/path/to/model")
safe_model_local_home = AutoModel.from_pretrained("~/models/model")
safe_model_local_windows = AutoModel.from_pretrained(r"C:\models\model")

# Example #32: A local directory stays local even with remote code enabled
safe_model_local_trust = AutoModel.from_pretrained(
    "./local_model",
    trust_remote_code=True,
)


# AutoTokenizer

# Example #33: Pinned commit hash
safe_tokenizer_commit = AutoTokenizer.from_pretrained(
    "org/model_name",
    revision="5d0f2e8a7f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
)

# Example #34: Local path
safe_tokenizer_local = AutoTokenizer.from_pretrained("./local_tokenizer")


# load_dataset

# Example #35: Pinned commit hash
safe_dataset_commit = load_dataset(
    "org_dataset",
    revision="5d0f2e8a7f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
)


# hf_hub_download

# Example #36: Pinned commit hash
safe_file_commit = hf_hub_download(
    repo_id="org/model_name",
    filename="config.json",
    revision="5d0f2e8a7f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
)


# snapshot_download

# Example #37: Pinned commit hash
safe_snapshot_commit = snapshot_download(
    repo_id="org/model_name",
    revision="5d0f2e8a7f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
)


# pipeline

# Example #38: Local pipeline directory
safe_pipeline_local = pipeline(model="./local_pipeline")
