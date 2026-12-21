// Synthetic pack fixtures for the relay interpreter tests. These are not
// provider packs and contain no real provider origins or licence text.
export const source = {
  "acme": {
    "id": "acme",
    "version": "1.0.0",
    "licence": "Synthetic relay test pack",
    "policy": {
      "read": [
        "/v1/servers(?:/[1-9][0-9]{0,15}(?:/metrics)?)?",
        "/v1/(?:flavors|zones|datacenters|pricing)",
        "/v1/images(?:/[1-9][0-9]{0,15})?",
        "/v1/actions/[1-9][0-9]{0,15}",
        "/v1/placement_groups/[1-9][0-9]{0,15}",
        "/v1/ssh_keys(?:/[1-9][0-9]{0,15})?",
        "/v1/(?:primary_ips|floating_ips)(?:/[1-9][0-9]{0,15})?",
        "/v1/load_balancers",
        "/v1/firewalls(?:/[1-9][0-9]{0,15})?",
        "/v1/firewalls/actions(?:/[1-9][0-9]{0,15})?"
      ],
      "volumeCreate": [
        "/name",
        "/zone",
        "/size",
        "/labels",
        "/automount",
        "/format"
      ],
      "serverAction": [
        { "command": "poweron", "class": "power" },
        { "command": "poweroff", "class": "power" },
        { "command": "shutdown", "class": "power" },
        { "command": "reboot", "class": "power" },
        { "command": "reset", "class": "power" },
        { "command": "rebuild", "class": "rebuild" },
        { "command": "request_console", "class": "console" },
        { "command": "create_image", "class": "disk" },
        { "command": "enable_backup", "class": "disk" }
      ],
      "create": [
        "/name",
        "/flavor",
        "/zone",
        "/image",
        "/start_after_create",
        "/user_data",
        "/labels",
        "/ssh_keys",
        "/public_net",
        "/firewalls"
      ],
      "firewall": {
        "path": "/v1/firewalls",
        "idPattern": "[1-9][0-9]{0,15}",
        "namePattern": "mcbp-fw-[0-9a-f]{32}(?:-[1-9][0-9]{0,3})?",
        "root": "/firewall",
        "labelKey": "mcbp-egress",
        "membershipTemplate": {
          "type": "label_selector",
          "label_selector": {
            "selector": "{selector}"
          }
        },
        "applyField": "/apply_to",
        "removeField": "/remove_from",
        "tagField": null,
        "targetIdField": null,
        "resourcesPath": null,
        "resourcesField": null,
        "resourceIdField": null,
        "resourceTypeField": null,
        "resourceType": null,
        "create": [
          "/name",
          "/labels",
          "/rules",
          "/apply_to"
        ],
        "update": [
          "/name",
          "/labels",
          "/rules",
          "/apply_to"
        ],
        "actions": {
          "set_rules": [
            "/rules"
          ],
          "apply_to_resources": [
            "/apply_to"
          ],
          "remove_from_resources": [
            "/remove_from"
          ]
        },
        "attach": [
          "/firewalls"
        ]
      }
    },
    "endpoint": {
      "origin": "https://api.acme.invalid",
      "minimumLeaseVersion": "1.3.0",
      "authHeader": "authorization",
      "authPrefix": "Bearer ",
      "authStyle": "bearer"
    },
    "runtime": {
      "leaseOnly": {
        "noQuery": [
          "/v1/pricing",
          "/v1/images"
        ],
        "anyQuery": [],
        "sentinelPath": "/v1/placement_groups/",
        "keyNameLookup": true,
        "catalogPath": null,
        "imagePattern": null
      },
      "consoleFields": [],
      "ownershipStyle": "labels",
      "trackPrimaryIps": true,
      "volumes": true,
      "checkVolumeRegion": false,
      "suppressionFingerprint": null,
      "imageRule": "type-in",
      "imagePath": "/v1/images/",
      "imageRoot": "/image",
      "sentinelRequired": true,
      "accountAlias": null,
      "accountPath": null,
      "metricsPath": null,
      "dependencyPattern": "/v[12]/(primary_ips|floating_ips|reserved_ips|reserved_ipv6|snapshots|load_balancers|images)(?:/([1-9][0-9]*))?",
      "resources": [
        {
          "kind": "servers",
          "route": "/v1/servers",
          "collection": "/servers",
          "response": "/servers",
          "rowId": "/id",
          "operations": [
            "list"
          ]
        },
        {
          "kind": "volumes",
          "route": "/v1/volumes",
          "collection": "/volumes",
          "response": "/volumes",
          "rowId": "/id",
          "operations": [
            "list",
            "read"
          ]
        },
        {
          "kind": "primary_ips",
          "route": "/v1/primary_ips",
          "collection": "/primary_ips",
          "response": "/primary_ips",
          "rowId": "/id",
          "operations": [
            "list"
          ]
        },
        {
          "kind": "floating_ips",
          "route": "/v1/floating_ips",
          "collection": "/floating_ips",
          "response": "/floating_ips",
          "rowId": "/id",
          "operations": [
            "list"
          ]
        },
        {
          "kind": "images",
          "route": "/v1/images",
          "collection": "/images",
          "response": "/images",
          "rowId": "/id",
          "operations": [
            "list",
            "read"
          ]
        },
        {
          "kind": "load_balancers",
          "route": "/v1/load_balancers",
          "collection": "/load_balancers",
          "response": "/load_balancers",
          "rowId": "/id",
          "operations": [
            "list"
          ]
        }
      ],
      "dependencies": [
        {
          "kind": "primary_ips",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "field",
              "field": "/assignee_id"
            }
          ]
        },
        {
          "kind": "floating_ips",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "field",
              "field": "/server"
            },
            {
              "strategy": "owner",
              "field": "/labels/mcbp-owner",
              "serverField": "/labels/mcbp-owner"
            }
          ]
        },
        {
          "kind": "volumes",
          "requireMarker": true,
          "matches": [
            {
              "strategy": "field",
              "field": "/server"
            },
            {
              "strategy": "owner",
              "field": "/labels/mcbp-owner",
              "serverField": "/labels/mcbp-owner"
            }
          ]
        },
        {
          "kind": "images",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "field",
              "field": "/bound_to",
              "typeField": "/type",
              "types": [
                "backup",
                "snapshot"
              ]
            },
            {
              "strategy": "field",
              "field": "/created_from/id",
              "typeField": "/type",
              "types": [
                "backup",
                "snapshot"
              ]
            },
            {
              "strategy": "owner",
              "field": "/labels/mcbp-owner",
              "serverField": "/labels/mcbp-owner",
              "typeField": "/type",
              "types": [
                "backup",
                "snapshot"
              ]
            }
          ]
        },
        {
          "kind": "load_balancers",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "targets",
              "field": "/targets",
              "typeField": "/type",
              "targetTypes": [
                "ip",
                "label_selector"
              ],
              "targetServerField": "/server/id"
            }
          ]
        }
      ]
    },
    "rules": {
      "serverPath": "/v1/servers",
      "keyPath": "/v1/ssh_keys",
      "volumePath": "/v1/volumes",
      "snapshotPath": "/v1/images/",
      "volumeId": "numeric",
      "actionStyle": "path",
      "ownerKey": "mcbp-owner",
      "ownerPattern": "m[a-f0-9]{62}",
      "planField": "/flavor",
      "regionField": "/zone",
      "imageField": "/image",
      "backupsField": "/backups",
      "nameField": "/name",
      "sshKeysField": "/ssh_keys",
      "sshKeyKind": "ids",
      "marker": "labels",
      "markerPath": "/labels",
      "labelListPath": "/labels/label",
      "labelKeyField": "/key",
      "labelValueField": "/value",
      "createRule": "network",
      "volumeSizeField": "/size",
      "networkField": "/public_net",
      "networkFields": [
        "/public_net/enable_ipv4",
        "/public_net/enable_ipv6"
      ],
      "volumeServerField": "/server",
      "actionFields": {
        "rebuild": [
          "/image"
        ]
      },
      "createErrors": [
        {
          "status": 400,
          "codePath": "/error/code",
          "values": [
            "out_of_stock"
          ],
          "as": "provider_capacity"
        },
        {
          "status": 403,
          "codePath": "/error/code",
          "values": [
            "out_of_stock"
          ],
          "as": "provider_capacity"
        },
        {
          "status": 422,
          "codePath": "/error/code",
          "values": [
            "out_of_stock"
          ],
          "as": "provider_capacity"
        },
        {
          "status": 400,
          "codePath": "/error/code",
          "values": [
            "plan_quota_exceeded"
          ],
          "as": "provider_quota"
        },
        {
          "status": 403,
          "codePath": "/error/code",
          "values": [
            "plan_quota_exceeded"
          ],
          "as": "provider_quota"
        },
        {
          "status": 422,
          "codePath": "/error/code",
          "values": [
            "plan_quota_exceeded"
          ],
          "as": "provider_quota"
        }
      ]
    },
    "receipt": {
      "root": "/server",
      "id": "/id",
      "name": "/name",
      "addresses": [
        "/public_net/ipv4/id",
        "/public_net/ipv6/id"
      ],
      "status": "/status"
    },
    "lease": {
      "marker": "labels",
      "selector": "label_selector",
      "selectorDelimiter": "=",
      "serverCollection": "/servers",
      "serverIdPattern": "[1-9][0-9]{0,15}",
      "serverIdType": "number",
      "rowIdField": "/id",
      "createRoot": null,
      "planField": "/flavor",
      "excludedPlanPrefix": null,
      "pagination": {
        "kind": "page-number",
        "pageParam": "page",
        "perPageParam": "per_page",
        "perPage": 50,
        "totalPagesPointer": "/meta/pagination/last_page",
        "totalRowsPointer": "/meta/pagination/total_entries",
        "nextPointer": "/meta/pagination/next_page"
      },
      "maxPages": 20,
      "responseStyle": "nested"
    },
    "teardown": {
      "ownership": {
        "pathTemplate": "/v1/servers/{id}",
        "pointer": "/server/labels",
        "kind": "labels",
        "key": "mcbp-lease"
      },
      "cascade": [
        {
          "pointer": "/server/public_net/ipv4/id",
          "kind": "primary_ips",
          "adoptIf": {
            "pathTemplate": "/v1/primary_ips/{item}",
            "checks": [
              {
                "pointer": "/primary_ip/assignee_type",
                "equals": "server"
              },
              {
                "pointer": "/primary_ip/assignee_id",
                "equalsServer": true
              },
              {
                "pointer": "/primary_ip/auto_delete",
                "equals": true
              }
            ]
          }
        },
        {
          "pointer": "/server/public_net/ipv6/id",
          "kind": "primary_ips",
          "adoptIf": {
            "pathTemplate": "/v1/primary_ips/{item}",
            "checks": [
              {
                "pointer": "/primary_ip/assignee_type",
                "equals": "server"
              },
              {
                "pointer": "/primary_ip/assignee_id",
                "equalsServer": true
              },
              {
                "pointer": "/primary_ip/auto_delete",
                "equals": true
              }
            ]
          }
        }
      ],
      "steps": [
        {
          "method": "DELETE",
          "pathTemplate": "/v1/servers/{id}",
          "expectStatus": [
            200,
            204,
            404
          ]
        }
      ],
      "absence": {
        "kind": "marker-list-empty",
        "pathTemplate": "/v1/servers/{id}",
        "expectStatus": 404
      }
    }
  },
  "globex": {
    "id": "globex",
    "version": "1.0.0",
    "licence": "Synthetic relay test pack",
    "policy": {
      "read": [
        "/v2/droplets(?:/[1-9][0-9]{0,15}(?:/backups(?:/policy)?|/firewalls|/destroy_with_associated_resources)?)?",
        "/v2/(?:sizes|regions|images)",
        "/v2/images/[1-9][0-9]{0,15}",
        "/v2/snapshots(?:/(?:[1-9][0-9]{0,15}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}))?",
        "/v2/droplets/backups/supported_policies",
        "/v2/actions/[1-9][0-9]{0,15}",
        "/v2/account/keys(?:/(?:[1-9][0-9]{0,15}|(?:[a-fA-F0-9]{2}:){15}[a-fA-F0-9]{2}))?",
        "/v2/monitoring/metrics/droplet/bandwidth",
        "/v2/(?:reserved_ips|reserved_ipv6|load_balancers)",
        "/v1/relay/account",
        "/v2/account",
        "/v2/firewalls(?:/[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})?"
      ],
      "volumeCreate": [
        "/name",
        "/region",
        "/size_gigabytes",
        "/description",
        "/tags",
        "/filesystem_type",
        "/filesystem_label"
      ],
      "serverAction": [
        { "command": "power_on", "class": "power" },
        { "command": "power_off", "class": "power" },
        { "command": "shutdown", "class": "power" },
        { "command": "reboot", "class": "power" },
        { "command": "power_cycle", "class": "power" },
        { "command": "rebuild", "class": "rebuild" },
        { "command": "snapshot", "class": "disk" },
        { "command": "restore", "class": "disk" },
        { "command": "enable_backups", "class": "disk" },
        { "command": "disable_backups", "class": "disk" }
      ],
      "create": [
        "/name",
        "/size",
        "/region",
        "/image",
        "/ssh_keys",
        "/backups",
        "/ipv6",
        "/monitoring",
        "/tags",
        "/user_data"
      ],
      "firewall": {
        "path": "/v2/firewalls",
        "idPattern": "[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}",
        "namePattern": "mcbp-fw-[0-9a-f]{32}(?:-[1-9][0-9]{0,3})?",
        "root": "/firewall",
        "labelKey": null,
        "membershipTemplate": null,
        "applyField": null,
        "removeField": null,
        "tagField": "/tags",
        "targetIdField": "/droplet_ids",
        "resourcesPath": "/resources",
        "resourcesField": "/resources",
        "resourceIdField": "/resource_id",
        "resourceTypeField": "/resource_type",
        "resourceType": "droplet",
        "create": [
          "/name",
          "/inbound_rules",
          "/outbound_rules",
          "/droplet_ids",
          "/tags"
        ],
        "update": [
          "/name",
          "/inbound_rules",
          "/outbound_rules",
          "/droplet_ids",
          "/tags"
        ],
        "actions": {},
        "attach": [],
        "tag": {
          "path": "/v2/tags",
          "namePattern": "mcbp-fw-[0-9a-f]{32}(?:-[1-9][0-9]{0,3})?"
        }
      }
    },
    "endpoint": {
      "origin": "https://api.globex.invalid",
      "minimumLeaseVersion": "1.4.0",
      "authHeader": "authorization",
      "authPrefix": "Bearer ",
      "authStyle": "bearer"
    },
    "runtime": {
      "leaseOnly": {
        "noQuery": [],
        "anyQuery": [
          "/v1/relay/account",
          "/v2/account",
          "/v2/account/keys/bc:52:4c:64:b9:99:90:dc:51:73:53:84:4e:fa:68:73",
          "/v2/regions",
          "/v2/sizes"
        ],
        "sentinelPath": null,
        "keyNameLookup": false,
        "catalogPath": "/v2/images",
        "imagePattern": "/v2/images/[1-9][0-9]{0,15}"
      },
      "consoleFields": [],
      "ownershipStyle": "tags",
      "trackPrimaryIps": false,
      "volumes": true,
      "checkVolumeRegion": true,
      "suppressionFingerprint": "bc:52:4c:64:b9:99:90:dc:51:73:53:84:4e:fa:68:73",
      "imageRule": "public-flag",
      "imagePath": "/v2/images/",
      "imageRoot": "/image",
      "sentinelRequired": false,
      "accountAlias": "/v1/relay/account",
      "accountPath": "/v2/account",
      "metricsPath": "/v2/monitoring/metrics/droplet/bandwidth",
      "dependencyPattern": "/v[12]/(primary_ips|floating_ips|reserved_ips|reserved_ipv6|snapshots|load_balancers|images)(?:/([1-9][0-9]*))?",
      "resources": [
        {
          "kind": "servers",
          "route": "/v2/droplets",
          "collection": "/droplets",
          "response": "/droplets",
          "rowId": "/id",
          "operations": [
            "list"
          ]
        },
        {
          "kind": "volumes",
          "route": "/v2/volumes",
          "collection": "/volumes",
          "response": "/volumes",
          "rowId": "/id",
          "operations": [
            "list",
            "read"
          ]
        },
        {
          "kind": "reserved_ips",
          "route": "/v2/reserved_ips",
          "collection": "/reserved_ips",
          "response": "/reserved_ips",
          "rowId": "/ip",
          "operations": [
            "list"
          ]
        },
        {
          "kind": "reserved_ipv6",
          "route": "/v2/reserved_ipv6",
          "collection": "/reserved_ipv6s",
          "response": "/reserved_ipv6s",
          "rowId": "/ip",
          "operations": [
            "list"
          ]
        },
        {
          "kind": "snapshots",
          "route": "/v2/snapshots",
          "collection": "/snapshots",
          "response": "/snapshots",
          "rowId": "/id",
          "operations": [
            "list",
            "read"
          ]
        },
        {
          "kind": "images",
          "route": "/v2/images",
          "collection": "/images",
          "response": "/images",
          "rowId": "/id",
          "operations": [
            "list",
            "read"
          ]
        },
        {
          "kind": "load_balancers",
          "route": "/v2/load_balancers",
          "collection": "/load_balancers",
          "response": "/load_balancers",
          "rowId": "/id",
          "operations": [
            "list"
          ]
        },
        {
          "kind": "primary_ips",
          "route": "/v2/primary_ips",
          "collection": "/primary_ips",
          "response": "/primary_ips",
          "rowId": "/ip",
          "operations": [
            "list"
          ]
        },
        {
          "kind": "floating_ips",
          "route": "/v2/floating_ips",
          "collection": "/floating_ips",
          "response": "/floating_ips",
          "rowId": "/ip",
          "operations": [
            "list"
          ]
        }
      ],
      "dependencies": [
        {
          "kind": "reserved_ips",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "field",
              "field": "/droplet/id"
            }
          ]
        },
        {
          "kind": "reserved_ipv6",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "field",
              "field": "/droplet/id"
            }
          ]
        },
        {
          "kind": "volumes",
          "requireMarker": true,
          "matches": [
            {
              "strategy": "array",
              "field": "/droplet_ids"
            }
          ]
        },
        {
          "kind": "snapshots",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "field",
              "field": "/resource_id",
              "typeField": "/resource_type",
              "types": [
                "droplet"
              ]
            }
          ]
        },
        {
          "kind": "load_balancers",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "array",
              "field": "/droplet_ids"
            },
            {
              "strategy": "tag",
              "field": "/tag",
              "serverField": "/tags"
            }
          ]
        },
        {
          "kind": "images",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "array",
              "field": "/droplet_ids"
            },
            {
              "strategy": "tag",
              "field": "/tag",
              "serverField": "/tags"
            }
          ]
        },
        {
          "kind": "primary_ips",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "array",
              "field": "/droplet_ids"
            },
            {
              "strategy": "tag",
              "field": "/tag",
              "serverField": "/tags"
            }
          ]
        },
        {
          "kind": "floating_ips",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "array",
              "field": "/droplet_ids"
            },
            {
              "strategy": "tag",
              "field": "/tag",
              "serverField": "/tags"
            }
          ]
        }
      ]
    },
    "rules": {
      "serverPath": "/v2/droplets",
      "keyPath": "/v2/account/keys",
      "volumePath": "/v2/volumes",
      "snapshotPath": "/v2/snapshots/",
      "volumeId": "uuid",
      "actionStyle": "body",
      "ownerKey": null,
      "ownerPattern": "mcbp:[a-f0-9]{64}",
      "planField": "/size",
      "regionField": "/region",
      "imageField": "/image",
      "backupsField": "/backups",
      "nameField": "/name",
      "sshKeysField": "/ssh_keys",
      "sshKeyKind": "ids",
      "marker": "tags",
      "markerPath": "/tags",
      "labelListPath": "/labels/label",
      "labelKeyField": "/key",
      "labelValueField": "/value",
      "createRule": "backups",
      "volumeSizeField": "/size_gigabytes",
      "networkField": "/public_net",
      "networkFields": [
        "/public_net/enable_ipv4",
        "/public_net/enable_ipv6"
      ],
      "volumeServerField": "/droplet_id",
      "actionFields": {
        "rebuild": [
          "/image"
        ]
      }
    },
    "receipt": {
      "root": "/droplet",
      "id": "/id",
      "name": "/name",
      "addresses": [],
      "status": "/status"
    },
    "lease": {
      "marker": "tags",
      "selector": "tag_name",
      "selectorDelimiter": ":",
      "serverCollection": "/droplets",
      "serverIdPattern": "[1-9][0-9]{0,15}",
      "serverIdType": "number",
      "rowIdField": "/id",
      "createRoot": null,
      "planField": "/size",
      "excludedPlanPrefix": "gpu-",
      "pagination": {
        "kind": "page-number",
        "pageParam": "page",
        "perPageParam": "per_page",
        "perPage": 200,
        "totalPagesPointer": null,
        "totalRowsPointer": "/meta/total",
        "nextPointer": "/links/pages/next"
      },
      "maxPages": 20,
      "responseStyle": "links"
    },
    "teardown": {
      "ownership": {
        "pathTemplate": "/v2/droplets/{id}",
        "pointer": "/droplet/tags",
        "kind": "tags",
        "key": "mcbp-lease"
      },
      "steps": [
        {
          "method": "DELETE",
          "pathTemplate": "/v2/droplets/{id}",
          "expectStatus": [
            200,
            204,
            404
          ]
        }
      ],
      "absence": {
        "kind": "marker-list-empty",
        "pathTemplate": "/v2/droplets/{id}",
        "expectStatus": 404
      }
    }
  },
  "initech": {
    "id": "initech",
    "version": "1.0.0",
    "licence": "Synthetic relay test pack",
    "policy": {
      "read": [
        "/1\\.3/server(?:/[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}(?:/(?:stop|start|restart))?)?",
        "/1\\.3/storage/[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}",
        "/1\\.3/storage/template",
        "/1\\.3/(?:plan|zone|price)",
        "/1\\.3/account"
      ],
      "volumeCreate": [],
      "serverAction": [
        { "command": "stop", "class": "power" },
        { "command": "start", "class": "power" },
        { "command": "restart", "class": "power" }
      ],
      "create": [
        "/zone",
        "/plan",
        "/title",
        "/hostname",
        "/labels",
        "/simple_backup",
        "/firewall",
        "/metadata",
        "/remote_access_enabled",
        "/password_delivery",
        "/login_user",
        "/login_user/username",
        "/login_user/create_password",
        "/login_user/ssh_keys/ssh_key",
        "/user_data",
        "/networking",
        "/storage_devices"
      ]
    },
    "endpoint": {
      "origin": "https://api.initech.invalid",
      "minimumLeaseVersion": "1.5.0",
      "authHeader": "authorization",
      "authPrefix": "Bearer ",
      "authStyle": "bearer"
    },
    "runtime": {
      "leaseOnly": {
        "noQuery": [
          "/1.3/zone",
          "/1.3/plan",
          "/1.3/price"
        ],
        "anyQuery": [],
        "sentinelPath": null,
        "keyNameLookup": false,
        "catalogPath": null,
        "imagePattern": null
      },
      "consoleFields": ["/remote_access_password"],
      "ownershipStyle": "labels",
      "trackPrimaryIps": false,
      "volumes": false,
      "checkVolumeRegion": true,
      "suppressionFingerprint": null,
      "imageRule": "template",
      "imagePath": "/1.3/storage/",
      "imageRoot": "/storage",
      "imageChecks": [
        {
          "pointer": "/type",
          "equals": "template"
        },
        {
          "pointer": "/access",
          "equals": "public"
        },
        {
          "pointer": "/state",
          "equals": "online"
        },
        {
          "pointer": "/template_type",
          "equals": "cloud-init"
        }
      ],
      "sentinelRequired": false,
      "accountAlias": null,
      "accountPath": null,
      "metricsPath": null,
      "dependencyPattern": "/1\\.3/(storage|ip_address)(?:/([a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}))?",
      "resources": [
        {
          "kind": "servers",
          "route": "/1.3/server",
          "collection": "/servers/server",
          "response": "/servers",
          "rowId": "/uuid",
          "operations": [
            "list"
          ]
        },
        {
          "kind": "volumes",
          "route": "/1.3/storage",
          "collection": "/storages/storage",
          "response": "/storages/storage",
          "rowId": "/uuid",
          "labelPath": "/labels",
          "operations": [
            "list",
            "read"
          ]
        },
        {
          "kind": "storage",
          "route": "/1.3/storage",
          "collection": "/storages/storage",
          "response": "/storages/storage",
          "rowId": "/uuid",
          "labelPath": "/labels",
          "operations": [
            "list"
          ]
        },
        {
          "kind": "ip_address",
          "route": "/1.3/ip_address",
          "collection": "/ip_addresses/ip_address",
          "response": "/ip_addresses/ip_address",
          "rowId": "/address",
          "operations": [
            "list"
          ]
        }
      ],
      "dependencies": [
        {
          "kind": "storage",
          "requireMarker": true,
          "matches": [
            {
              "strategy": "array",
              "field": "/servers/server"
            }
          ]
        },
        {
          "kind": "ip_address",
          "requireMarker": false,
          "matches": [
            {
              "strategy": "field",
              "field": "/server"
            }
          ]
        }
      ]
    },
    "rules": {
      "serverPath": "/1.3/server",
      "keyPath": "/1.3/account",
      "volumePath": "/1.3/storage",
      "snapshotPath": "/1.3/storage/",
      "volumeId": "uuid",
      "actionStyle": "path",
      "ownerKey": "mcbp-owner",
      "ownerPattern": "mcbp-[a-f0-9]{64}",
      "planField": "/plan",
      "regionField": "/zone",
      "imageField": "/storage_devices/storage_device/0/storage",
      "backupsField": "/simple_backup",
      "nameField": "/hostname",
      "sshKeysField": "/login_user/ssh_keys/ssh_key",
      "sshKeyKind": "public-keys",
      "marker": "label-list",
      "markerPath": "/labels/label",
      "labelListPath": "/labels/label",
      "labelKeyField": "/key",
      "labelValueField": "/value",
      "createRule": "none",
      "volumeSizeField": "/size",
      "networkField": "/networking",
      "networkFields": [
        "/networking/interfaces",
        "/networking/interfaces/interface"
      ],
      "volumeServerField": "/servers/server",
      "actionFields": {
        "stop": [
          "/stop_server"
        ],
        "start": [
          "/server"
        ],
        "restart": [
          "/restart_server"
        ]
      },
      "createRequired": [
        {
          "field": "/simple_backup",
          "equals": "no"
        }
      ],
      "createDevices": {
        "pointer": "/storage_devices/storage_device",
        "fields": [
          "/action",
          "/storage",
          "/size",
          "/tier",
          "/title",
          "/labels"
        ],
        "actionField": "/action",
        "sourceField": "/storage",
        "sizeField": "/size",
        "labelField": "/labels",
        "actions": [
          "clone",
          "create"
        ],
        "certified": [
          "clone"
        ]
      }
    },
    "receipt": {
      "root": "/server",
      "id": "/uuid",
      "name": "/hostname",
      "addresses": [
        "/ip_addresses/ip_address/0/address",
        "/ip_addresses/ip_address/1/address"
      ],
      "status": "/state"
    },
    "lease": {
      "marker": "label-list",
      "selector": null,
      "selectorDelimiter": "=",
      "serverCollection": "/servers/server",
      "serverIdPattern": "[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}",
      "serverIdType": "string",
      "rowIdField": "/uuid",
      "createRoot": "/server",
      "planField": "/plan",
      "excludedPlanPrefix": null,
      "pagination": {
        "kind": "offset-limit",
        "offsetParam": "offset",
        "limitParam": "limit",
        "limit": 100
      },
      "maxPages": 20,
      "responseStyle": "nested"
    },
    "teardown": {
      "ownership": {
        "pathTemplate": "/1.3/server/{id}",
        "pointer": "/server/labels/label",
        "kind": "label-list",
        "key": "mcbp-lease"
      },
      "steps": [
        {
          "method": "GET",
          "pathTemplate": "/1.3/server/{id}",
          "expectStatus": [
            200,
            404
          ]
        },
        {
          "method": "POST",
          "pathTemplate": "/1.3/server/{id}/stop",
          "body": {
            "stop_server": {
              "stop_type": "hard"
            }
          },
          "expectStatus": [
            200,
            202,
            404
          ],
          "stateConflict": {
            "statuses": [
              400
            ],
            "pathTemplate": "/1.3/server/{id}",
            "pointer": "/server/state",
            "equals": "stopped"
          }
        },
        {
          "method": "GET",
          "pathTemplate": "/1.3/server/{id}",
          "expectStatus": [
            200,
            404
          ],
          "waitFor": {
            "pathTemplate": "/1.3/server/{id}",
            "pointer": "/server/state",
            "equals": "stopped",
            "timeoutSeconds": 60,
            "intervalSeconds": 5
          }
        },
        {
          "method": "DELETE",
          "pathTemplate": "/1.3/server/{id}",
          "query": {
            "storages": "0"
          },
          "expectStatus": [
            200,
            204,
            404
          ]
        },
        {
          "method": "DELETE",
          "pathTemplate": "/1.3/storage/{item}",
          "query": {
            "backups": "keep"
          },
          "expectStatus": [
            200,
            204,
            404
          ],
          "forEach": {
            "fromStep": 0,
            "pointer": "/server/storage_devices/storage_device",
            "idPointer": "/storage",
            "ownership": {
              "pathTemplate": "/1.3/storage/{item}",
              "pointer": "/storage/labels",
              "kind": "label-list",
              "key": "mcbp-lease"
            }
          }
        }
      ],
      "absence": {
        "kind": "marker-list-empty",
        "pathTemplate": "/1.3/server/{id}",
        "expectStatus": 404
      }
    }
  }
};

/**
 * A fictional provider with no label or tag field at all: the server name is the whole
 * ownership marker. It also uses a custom auth header, an unpaginated list and no volumes.
 * Fictional, like the other fixtures; the control plane's real packs never appear here.
 */
const umbrella = structuredClone(source.acme);
umbrella.id = 'umbrella';
umbrella.endpoint = {
  origin: 'https://api.umbrella.invalid',
  minimumLeaseVersion: '2.0.0',
  authHeader: 'x-open-token',
  authPrefix: '',
  authStyle: 'bearer',
};
umbrella.policy = {
  ...umbrella.policy,
  volumeCreate: [],
  // `firewall.attach` is inherited from acme, so the create body must keep the field an
  // atomic firewall attach names, or the fixture would document an impossible create.
  create: ['/name', '/flavor', '/zone', '/image', '/ssh_keys', '/user_data', '/firewalls'],
};
umbrella.runtime = {
  ...umbrella.runtime,
  ownershipStyle: 'name',
  volumes: false,
  sentinelRequired: false,
  trackPrimaryIps: false,
  resources: umbrella.runtime.resources.filter((resource) => resource.kind !== 'volumes'),
  dependencies: umbrella.runtime.dependencies.filter((item) => item.kind !== 'volumes'),
};
umbrella.rules = {
  ...umbrella.rules,
  marker: 'name',
  markerPath: '/name',
  createRule: 'none',
  ownershipNamePrefix: '^mcbp-',
};
umbrella.lease = {
  ...umbrella.lease,
  marker: 'name',
  selector: null,
  pagination: { kind: 'none' },
  responseStyle: 'nested',
};
umbrella.teardown = {
  ownership: { pathTemplate: '/v1/servers/{id}', pointer: '/server/name', kind: 'name' },
  steps: [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [200, 204, 404] }],
  absence: { kind: 'marker-list-empty', pathTemplate: '/v1/servers/{id}', expectStatus: 404 },
};
source.umbrella = umbrella;

/**
 * A fictional provider whose create and read bodies are the resource itself (no envelope),
 * whose list body is the row array, whose order route is not its collection route, and
 * whose SSH key ids are opaque strings. Fictional, like the other fixtures.
 */
const hooli = structuredClone(source.globex);
hooli.id = 'hooli';
hooli.endpoint = {
  origin: 'https://api.hooli.invalid',
  minimumLeaseVersion: '2.0.0',
  authHeader: 'authorization',
  authPrefix: 'Bearer ',
  authStyle: 'bearer',
};
hooli.receipt = { root: '', id: '/id', name: '/name', addresses: [], status: '/status' };
hooli.policy = {
  ...hooli.policy,
  read: ['/v1/servers(?:/[1-9][0-9]{0,15})?', '/v1/images/(?:[1-9][0-9]{0,15})?', '/v1/(?:sizes|regions)'],
  create: ['/name', '/size', '/region', '/image', '/ssh_keys', '/tags', '/backups', '/user_data'],
};
hooli.rules = {
  ...hooli.rules,
  serverPath: '/v1/servers',
  createPath: '/v1/orders',
  sshKeyKind: 'opaque',
  sshKeyIdPattern: '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',
};
hooli.runtime = {
  ...hooli.runtime,
  ownershipStyle: 'tags',
  volumes: false,
  imageRule: 'type-in',
  imagePath: '/v1/images/',
  // The image read answers with the row itself, so the document is the image.
  imageRoot: '',
  resources: hooli.runtime.resources.filter((resource) => resource.kind !== 'volumes'),
  dependencies: [],
};
hooli.runtime.resources = [
  { kind: 'servers', route: '/v1/servers', collection: '', response: '', rowId: '/id', operations: ['list'] },
];
hooli.lease = {
  ...hooli.lease,
  marker: 'tags',
  serverCollection: '',
  pagination: { kind: 'none' },
  responseStyle: 'array',
};
hooli.teardown = {
  ownership: { pathTemplate: '/v1/servers/{id}', pointer: '/tags', kind: 'tags', key: 'mcbp-lease' },
  steps: [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [200, 204, 404] }],
  absence: { kind: 'marker-list-empty', pathTemplate: '/v1/servers/{id}', expectStatus: 404 },
};
source.hooli = hooli;
