macro_rules! string_enum {
    (
        $(#[$attribute:meta])*
        pub enum $name:ident {
            $($(#[$variant_attribute:meta])* $variant:ident,)*
        }
    ) => {
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, serde::Serialize)]
        $(#[$attribute])*
        pub enum $name {
            $($(#[$variant_attribute])* $variant,)*
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                use self::$name as Label;

                // Share the variant names and aliases with the public enum.
                #[derive(serde::Deserialize)]
                #[serde(remote = "Label")]
                $(#[$attribute])*
                enum $name {
                    $($(#[$variant_attribute])* $variant,)*
                }

                if deserializer.is_human_readable() {
                    // Reading a string excludes externally tagged objects.
                    let value = <String as serde::Deserialize>::deserialize(deserializer)?;
                    $name::deserialize(serde::de::value::StrDeserializer::new(&value))
                } else {
                    $name::deserialize(deserializer)
                }
            }
        }
    };
}

pub(crate) use string_enum;
