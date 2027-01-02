use super::*;

/// Project a complete, device-scoped legacy pull into the typed policy lane.
pub(super) fn project(
    data: &Value,
    device_id: &str,
    server_ms: u64,
) -> Result<PolicySnapshot, Error> {
    let root = object(data)?;
    family_scoped_id(Some(&Value::String(device_id.to_owned())))?;
    let list = |name: &str| -> Result<&Vec<Value>, Error> {
        let list = object(root.get(name).ok_or(Error::InvalidResponse)?)?;
        text(list.get("version"))?;
        array(list.get("data"))
    };
    let devices = list("devices")?;
    let matching: Vec<_> = devices
        .iter()
        .filter(|v| v.get("deviceId").and_then(Value::as_str) == Some(device_id))
        .collect();
    if matching.len() != 1 {
        return Err(Error::InvalidResponse);
    }
    let child_id = family_scoped_id(matching[0].get("currentUserId"))?;
    let users = list("users")?;
    let matching: Vec<_> = users
        .iter()
        .filter(|v| v.get("id").and_then(Value::as_str) == Some(child_id))
        .collect();
    if matching.len() != 1 {
        return Err(Error::InvalidResponse);
    }
    let child = object(matching[0])?;
    if child.get("type").and_then(Value::as_str) != Some("child")
        || safe_number(child.get("disableLimitsUntil"))? != 0
        || text_or_empty(child.get("blockedTimes"))? != ""
        || text_or_empty(child.get("categoryForNotAssignedApps"))? != ""
        || safe_number(child.get("flags"))? != 0
        || child.contains_key("llc")
        || child.contains_key("pbd")
        || (!bool_value(child.get("relaxPrimaryDevice"))?
            && child.get("currentDevice").and_then(Value::as_str) != Some(device_id))
    {
        return Err(Error::InvalidResponse);
    }
    let zone = text(child.get("timeZone"))?;
    let empty = Vec::new();
    let entries = |name: &str| -> Result<&Vec<Value>, Error> {
        match root.get(name) {
            Some(v) => array(Some(v)),
            None => Ok(&empty),
        }
    };
    let bases: Vec<Value> = entries("categoryBase")?
        .iter()
        .filter(|v| v.get("childId").and_then(Value::as_str) == Some(child_id))
        .cloned()
        .collect();
    let ids = category_ids(&bases)?;
    if ids.len() != bases.len() {
        return Err(Error::InvalidResponse);
    }
    let filter = |name: &str| -> Result<Vec<Value>, Error> {
        let mut result = Vec::new();
        for item in entries(name)? {
            let id = family_scoped_id(object(item)?.get("categoryId"))?;
            if ids.contains(id) {
                result.push(item.clone());
            }
        }
        Ok(result)
    };
    let rules = filter("rules")?;
    let used = filter("usedTimes")?;
    let assignments = filter("categoryApp")?;
    let descriptor = json!({"version": 2, "deviceId": device_id, "childId": child_id,
        "timeZone": zone, "serverTimeMs": server_ms, "categoryBase": bases,
        "assignments": [], "rules": rules, "usedTimes": used});
    let mut parsed = parse_desktop_policy(
        &descriptor,
        safe_number(root.get("fullVersion"))?,
        safe_number(root.get("apiLevel"))?,
    )?;
    if parsed.health == PolicyHealth::UnsupportedPolicy {
        return Err(Error::InvalidResponse);
    }
    apply_windows_category_apps(&mut parsed.policy, &Value::Array(assignments), device_id)?;
    // The typed parser saw no assignments until the standard groups were decoded.
    if parsed
        .policy
        .categories
        .iter()
        .any(|category| !category.desktop_apps.is_empty())
    {
        parsed.health = PolicyHealth::Ready;
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        json!({
          "fullVersion":1,"apiLevel":9,"devices":{"version":"v","data":[{"deviceId":"DEV123","currentUserId":"CHD123"}]},
          "users":{"version":"v","data":[{"id":"CHD123","type":"child","timeZone":"Europe/Berlin","disableLimitsUntil":0,"blockedTimes":"","categoryForNotAssignedApps":"","flags":0,"relaxPrimaryDevice":false,"currentDevice":"DEV123"}]},
          "categoryBase":[{"categoryId":"CAT123","childId":"CHD123","title":"Study","blockedTimes":"","extraTime":0,"extraTimeDay":0,"tempBlocked":false,"tempBlockTime":0,"version":"v","parentCategoryId":"","blockAllNotifications":false,"timeWarnings":0,"mblCharging":0,"mblMobile":0,"sort":0,"networks":[],"dlu":0,"flags":0,"blockNotificationDelay":0,"atw":[]}],
          "categoryApp":[{"categoryId":"CAT123","version":"v","apps":["com.example.android","windows.app.x666f6f2e657865"]}],
          "rules":[{"categoryId":"CAT123","version":"v","rules":[]}],
          "usedTimes":[{"categoryId":"CAT123","version":"v","times":[],"sessionDurations":[]}]
        })
    }

    #[test]
    fn projects_only_explicit_windows_ids() {
        let policy = project(&fixture(), "DEV123", 1_700_000_000_000).unwrap();
        assert_eq!(policy.health, PolicyHealth::Ready);
        let category = &policy.policy.categories[0];
        assert_eq!(category.assignment_version, "v");
        assert_eq!(category.desktop_apps.len(), 1);
        assert_eq!(category.desktop_apps[0].bundle_id, "foo.exe");
    }

    #[test]
    fn rejects_incomplete_and_unsupported_scope() {
        let mut data = fixture();
        data["users"]["data"][0]["flags"] = json!(1);
        assert!(project(&data, "DEV123", 1_700_000_000_000).is_err());
        let mut data = fixture();
        data["categoryApp"] = json!([]);
        assert!(project(&data, "DEV123", 1_700_000_000_000).is_err());
        let mut data = fixture();
        data["categoryApp"][0]["apps"] = json!(["windows.app.xzz"]);
        assert!(project(&data, "DEV123", 1_700_000_000_000).is_err());
    }
}
