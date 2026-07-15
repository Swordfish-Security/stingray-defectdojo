import argparse
import json
import logging

import requests
import urllib3
from mdast_cli_core.api import mDastAPI as mDast

from helpers import get_localization, get_scan_creation_date, severity


def parse_args():
    parser = argparse.ArgumentParser(
        description='get stingray scan results as generic DefectDojo json and import them.')
    parser.add_argument('--url', '-u', type=str, help='System url, should be with /rest,'
                                                      ' example: https://saas.stingray/rest', required=True)
    parser.add_argument('--login', '-l', type=str, help='System login', required=True)
    parser.add_argument('--password', '-p', type=str, help='System password', required=True)
    parser.add_argument('--scan_id', '-id', type=int, help='Scan id', required=True)
    parser.add_argument('--file_name', '-file', type=str, help='Custom file name', default='stingray_scan')
    parser.add_argument('--dojo_url', '-dojo', type=str, help='Url to DefectDojo', required=True)
    parser.add_argument('--dojo_key', '-key', type=str, help='DefectDojo api v2 key', required=True)
    parser.add_argument('--engagement_id', '-e', type=int, help='DefectDojo engagement id', required=True)
    parser.add_argument('--dojo_environment', '-env', type=str, help='DefectDojo environment', default='',
                        choices=['Default', 'Development', 'Lab', 'Pre-prod', 'Production', 'Staging', 'Test'])
    parser.add_argument('--dojo_min_severity', '-min', type=str, help='DefectDojo minimal severity', default='Info',
                        choices=['Info', 'Low', 'Medium', 'High', 'Critical'])

    arguments = parser.parse_args()

    return arguments


def get_scan(import_scan_id):
    logging.info(f'Collecting scan {import_scan_id} results..')
    dast_info = {'findings': []}
    make_num = lambda s: ''.join([c for c in s if c.isdigit()])
    issue_data_keys = stingray.get_localization_issue_data_keys().json()
    dast_json = stingray.download_scan_json_result(import_scan_id).json()
    dast_issues = dast_json['defects']
    for issue in dast_issues:
        # All required data (project issue id, CWE) is taken directly from the JSON report:
        # requesting /dast_issues/{id}/ by the id parsed from the defect name is not reliable,
        # because since Stingray release 2026.6 the STG-... number in the name is the project
        # issue id (same as in the UI), not the internal dast issue id.
        # Fallback for older Stingray versions where the report has no 'project_issue_id'/'cwe'
        # fields: use the id parsed from the defect name and an empty CWE list.
        issue_id = issue['name'].split('.')[0].replace('STG-', '')
        project_issue_id = issue.get('project_issue_id', issue_id)
        cwe_list = issue.get('cwe') or []
        issue_link = f"{url.replace('rest', '')}scans/{import_scan_id}/defects?defect={project_issue_id}"
        try:
            issue_data_for_dojo = {
                "vuln_id_from_tool": f"{project_issue_id}",
                "cve": f"{project_issue_id}",
                "cwe": make_num(cwe_list[0]) if cwe_list else 0,
                "title": f"{issue['name'].split(' ', 1)[1][:50]}",
                "description": f"{issue['name']}\n\n{issue['description']}\n"
                               f"\n{get_localization(issue_data_keys, issue['details'][0])}\n",
                "severity": f"{severity[issue['severity']]}",
                "mitigation": f"{issue['requirement']}",
                "references": f"{issue_link}\n\n{issue['recommendations']}\n\n"
                              f"CWE list:{'  '.join(map(str, cwe_list))}"
            }
            dast_info['findings'].append(issue_data_for_dojo)
        except ValueError:
            raise RuntimeError('Something goes wrong during parsing results')

    logging.info(f'{len(dast_issues)} issues was found')

    return dast_info


def import_scan_to_dojo(file_path):
    headers = {'Authorization': f'Token {dojo_api_key}'}
    data = {
        'engagement': engagement_id,
        'scan_type': 'Generic Findings Import',
        'environment': dojo_environment,
        'minimum_severity': dojo_min_severity,
        'scan_date': get_scan_creation_date(stingray, scan_id),
        'test_title': 'Stingray'
    }
    form_data = {
        'file': open(file_path, 'rb')
    }
    return requests.post(f'{dojo_url}/api/v2/import-scan/',
                         data=data, files=form_data, headers=headers, verify=False)


if __name__ == '__main__':
    # logger
    log_level = logging.INFO
    log_format = "[%(levelname)s] (%(asctime)s): %(message)s"
    logging.basicConfig(level=log_level, format=log_format)
    logging.info('Start importing Stingray scan to DefectDojo')
    urllib3.disable_warnings()

    # arguments
    args = parse_args()
    url = args.url
    login = args.login
    password = args.password
    scan_id = args.scan_id
    dojo_url = args.dojo_url
    dojo_api_key = args.dojo_key
    engagement_id = args.engagement_id
    dojo_environment = args.dojo_environment
    dojo_min_severity = args.dojo_min_severity
    file_name = f'{args.file_name}_{scan_id}_defectDojo_format.json'

    # get scan from sting
    logging.info('Logging in Stingray..')
    stingray = mDast(url, login, password)
    logging.info(f"Logged in as {stingray.current_context['username']}")
    scan_info = get_scan(scan_id)
    logging.info('Saving issues to json in generic DefectDojo format...')
    with open(file_name, 'w') as outfile:
        json.dump(scan_info, outfile, sort_keys=False, indent=4, ensure_ascii=False)
    logging.info(f'{file_name} with issues from scan {scan_id} was successfully created')

    # import to dojo
    logging.info(f'Importing scan issues {scan_id} from {file_name} to engagement {engagement_id}')
    import_dojo_resp = import_scan_to_dojo(file_name)
    if import_dojo_resp.status_code == 201:
        logging.info('Success!')
    else:
        logging.info('Something went wrong')
        logging.info(f'Error - {import_dojo_resp.json()}')
