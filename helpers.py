severity = {
    0: "Info",
    1: "Info",
    2: "Low",
    3: "Medium",
    4: "High",
    5: "Critical"
}


def get_scan_creation_date(stingray, scan_id):
    response = stingray.get_scan_info(scan_id)
    if response.status_code != 200:
        raise RuntimeError(f'Failed to get scan {scan_id} info: '
                           f'HTTP {response.status_code} - {response.text[:200]}')
    try:
        return response.json()['created_at'][0:10]
    except (ValueError, KeyError):
        raise RuntimeError(f'Failed to get scan {scan_id} info: '
                           f'unexpected response - {response.text[:200]}')


def get_localization(issue_data_keys, issue_info):
    result_string = ""
    for k, v in issue_info.items():
        if k in issue_data_keys:
            result_string += f"{issue_data_keys[k]}: {v}\n"
        else:
            result_string += f"{k}: {v}\n"

    return result_string
