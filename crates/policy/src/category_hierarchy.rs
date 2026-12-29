//! Standalone category ancestry and assignment resolution.
//!
//! Construct from a complete snapshot for one child. Invalid graphs are rejected
//! rather than silently dropping restrictions. An empty parent/default means none.

use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Category<'a> {
    pub id: &'a str,
    pub child_id: &'a str,
    pub parent_id: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HierarchyError {
    EmptyChildId,
    EmptyCategoryId,
    WrongChild {
        category_id: String,
    },
    DuplicateCategory {
        category_id: String,
    },
    MissingParent {
        category_id: String,
        parent_id: String,
    },
    Cycle {
        category_id: String,
    },
    InvalidDefault {
        category_id: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssignmentSource {
    Explicit,
    Default,
}

/// A leaf-to-root chain, with each category appearing exactly once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAssignment<'a> {
    pub source: AssignmentSource,
    pub categories: Vec<&'a str>,
}

pub struct CategoryHierarchy<'a> {
    parents: HashMap<&'a str, &'a str>,
    default: Option<&'a str>,
}

impl<'a> CategoryHierarchy<'a> {
    pub fn new(
        child_id: &str,
        categories: impl IntoIterator<Item = Category<'a>>,
        default_id: &'a str,
    ) -> Result<Self, HierarchyError> {
        if child_id.is_empty() {
            return Err(HierarchyError::EmptyChildId);
        }
        let mut parents = HashMap::new();
        for category in categories {
            if category.id.is_empty() {
                return Err(HierarchyError::EmptyCategoryId);
            }
            if category.child_id != child_id {
                return Err(HierarchyError::WrongChild {
                    category_id: category.id.into(),
                });
            }
            if parents.insert(category.id, category.parent_id).is_some() {
                return Err(HierarchyError::DuplicateCategory {
                    category_id: category.id.into(),
                });
            }
        }
        for (&id, &parent) in &parents {
            if !parent.is_empty() && !parents.contains_key(parent) {
                return Err(HierarchyError::MissingParent {
                    category_id: id.into(),
                    parent_id: parent.into(),
                });
            }
        }
        // A completed path need not be traversed again, including shared roots.
        let mut completed = HashSet::new();
        for &start in parents.keys() {
            let mut path = HashSet::new();
            let mut current = start;
            while !current.is_empty() && !completed.contains(current) {
                if !path.insert(current) {
                    return Err(HierarchyError::Cycle {
                        category_id: current.into(),
                    });
                }
                current = parents[current];
            }
            completed.extend(path);
        }
        let default = if default_id.is_empty() {
            None
        } else if parents.contains_key(default_id) {
            Some(default_id)
        } else {
            return Err(HierarchyError::InvalidDefault {
                category_id: default_id.into(),
            });
        };
        Ok(Self { parents, default })
    }

    /// Resolve an already-selected explicit assignment, then the default.
    /// An absent or unknown explicit ID falls back as Android does. `None`
    /// means no category was resolved; the caller decides how to enforce it.
    /// App identity, activity/device precedence and allowlists are out of scope.
    pub fn resolve(&self, explicit_id: Option<&str>) -> Option<ResolvedAssignment<'a>> {
        let explicit =
            explicit_id.and_then(|id| self.parents.get_key_value(id).map(|(&key, _)| key));
        let (mut current, source) = match explicit {
            Some(id) => (id, AssignmentSource::Explicit),
            None => (self.default?, AssignmentSource::Default),
        };
        let mut categories = Vec::new();
        while !current.is_empty() {
            categories.push(current);
            current = self.parents[current];
        }
        Some(ResolvedAssignment { source, categories })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat(id: &'static str, parent_id: &'static str) -> Category<'static> {
        Category {
            id,
            child_id: "child",
            parent_id,
        }
    }

    #[test]
    fn explicit_and_default_resolve_leaf_to_root() {
        let tree = CategoryHierarchy::new(
            "child",
            [
                cat("root", ""),
                cat("middle", "root"),
                cat("leaf", "middle"),
                cat("sibling", "root"),
            ],
            "sibling",
        )
        .unwrap();
        assert_eq!(
            tree.resolve(Some("leaf")),
            Some(ResolvedAssignment {
                source: AssignmentSource::Explicit,
                categories: vec!["leaf", "middle", "root"]
            })
        );
        assert_eq!(
            tree.resolve(None),
            Some(ResolvedAssignment {
                source: AssignmentSource::Default,
                categories: vec!["sibling", "root"]
            })
        );
        assert_eq!(tree.resolve(Some("deleted")), tree.resolve(None));
        assert_eq!(tree.resolve(Some("root")).unwrap().categories, vec!["root"]);
    }

    #[test]
    fn no_assignment_or_default_is_unresolved() {
        let tree = CategoryHierarchy::new("child", [cat("root", "")], "").unwrap();
        assert_eq!(tree.resolve(None), None);
        assert_eq!(tree.resolve(Some("missing")), None);
        assert_eq!(tree.resolve(Some("")), None);
        assert_eq!(
            CategoryHierarchy::new("child", [], "")
                .unwrap()
                .resolve(None),
            None
        );
    }

    #[test]
    fn rejects_missing_cross_child_and_duplicate_records() {
        assert!(matches!(
            CategoryHierarchy::new("child", [cat("a", "missing")], ""),
            Err(HierarchyError::MissingParent { .. })
        ));
        assert!(matches!(
            CategoryHierarchy::new(
                "child",
                [Category {
                    id: "a",
                    child_id: "other",
                    parent_id: ""
                }],
                ""
            ),
            Err(HierarchyError::WrongChild { .. })
        ));
        assert!(matches!(
            CategoryHierarchy::new("child", [cat("a", ""), cat("a", "")], ""),
            Err(HierarchyError::DuplicateCategory { .. })
        ));
        assert!(matches!(
            CategoryHierarchy::new("child", [cat("a", "")], "missing"),
            Err(HierarchyError::InvalidDefault { .. })
        ));
        assert!(matches!(
            CategoryHierarchy::new("", [], ""),
            Err(HierarchyError::EmptyChildId)
        ));
        assert!(matches!(
            CategoryHierarchy::new("child", [cat("", "")], ""),
            Err(HierarchyError::EmptyCategoryId)
        ));
    }

    #[test]
    fn rejects_self_and_indirect_cycles_even_when_not_assigned() {
        assert!(matches!(
            CategoryHierarchy::new("child", [cat("a", "a")], ""),
            Err(HierarchyError::Cycle { .. })
        ));
        assert!(matches!(
            CategoryHierarchy::new(
                "child",
                [cat("root", ""), cat("a", "b"), cat("b", "c"), cat("c", "a")],
                "root"
            ),
            Err(HierarchyError::Cycle { .. })
        ));
    }
}
