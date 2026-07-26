---------------------------------------------------------------------------
-- Sentinel IDS - Snort 3 Configuration
-- Passive NIDS monitoring on wlan0
---------------------------------------------------------------------------

HOME_NET = '192.168.183.0/24'
EXTERNAL_NET = '!$HOME_NET'

-- Override daq for passive monitoring (not inline)
daq =
{
    modules =
    {
        {
            name = 'afpacket',
            mode = 'passive',
        }
    },
    inputs =
    {
        'wlan0',
    },
    snaplen = 1518
}

include '/etc/snort/snort_defaults.lua'

-- Override RULE_PATH AFTER snort_defaults.lua sets it
RULE_PATH = '/home/codex/Desktop/codealpha cyber sec internship/task2/sentinel-ids/snort/etc'

-- Network inspection
stream = { }
stream_ip = { }
stream_icmp = { }
stream_tcp = { }
stream_udp = { }

-- Detection engine
ips =
{
    variables = default_variables,
    include = RULE_PATH .. '/local.rules',
}

-- Output: fast alert file
alert_fast = { file = true }
