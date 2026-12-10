"""Read historical TEST candidates for production promotion only."""
import re

REPOSITORY = "aske312/agent-relay"
API_PREFIX = "https://api.github.com/repos/" + REPOSITORY + "/"


def find_test_artifact(fetch_json, commit=None, tag=None):
    query = 'actions/workflows/agent.yml/runs?branch=test-agent&event=push&status=success&per_page=100'
    if commit:
        if not re.fullmatch(r'[0-9a-f]{40}', commit): raise ValueError('Invalid candidate commit')
    for run in fetch_json(query).get('workflow_runs', []):
        if (run.get('status') != 'completed' or run.get('conclusion') != 'success'
                or run.get('event') != 'push' or run.get('head_branch') != 'test-agent'
                or not re.fullmatch(r'[0-9a-f]{40}', run.get('head_sha', ''))):
            continue
        if (run.get('head_repository') or {}).get('full_name', REPOSITORY) != REPOSITORY: continue
        if type(run.get('id')) is not int or run['id'] <= 0: continue
        records = fetch_json('actions/runs/'+str(run['id'])+'/artifacts?per_page=100').get('artifacts', [])
        candidates = []
        for artifact in records:
            match = re.fullmatch(r'(agent-v\d+\.\d+\.\d+-rc\.[1-9]\d*)-attempt\.([1-9]\d*)', artifact.get('name', ''))
            if not match or (tag and match[1] != tag) or artifact.get('expired') is not False: continue
            if (type(artifact.get('id')) is not int or artifact['id'] <= 0
                    or type(artifact.get('size_in_bytes')) is not int or not 0 < artifact['size_in_bytes'] <= 6*1024*1024
                    or not re.fullmatch(r'sha256:[0-9a-f]{64}', artifact.get('digest', ''))
                    or not re.fullmatch(re.escape(API_PREFIX)+r'actions/artifacts/[1-9]\d*/zip', artifact.get('archive_download_url', ''))):
                raise ValueError('Invalid test artifact')
            if artifact['archive_download_url'] != API_PREFIX+'actions/artifacts/'+str(artifact['id'])+'/zip':
                raise ValueError('Artifact download identity differs')
            candidates.append((int(match[2]), {**artifact, 'candidate_tag':match[1], 'candidate_commit':run['head_sha']}))
        if candidates:
            chosen = max(candidates,key=lambda row:row[0])[1]
            reference = fetch_json('git/ref/tags/'+chosen['candidate_tag'])['object']
            canonical = reference.get('sha','')
            if reference.get('type') != 'commit' or not re.fullmatch(r'[0-9a-f]{40}',canonical) or (commit and canonical != commit):
                raise ValueError('Test artifact does not match its verified tag')
            chosen['candidate_commit'] = canonical
            if canonical != run['head_sha']:
                original_tree = fetch_json('git/commits/'+canonical)['tree']['sha']
                tested_tree = fetch_json('git/commits/'+run['head_sha'])['tree']['sha']
                if original_tree != tested_tree: raise ValueError('Workflow and candidate code differ')
                chosen['candidate_tree'] = tested_tree
            return chosen
    raise ValueError('No verified test build is available')
