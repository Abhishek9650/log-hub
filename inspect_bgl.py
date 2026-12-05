
import pandas as pd

df = pd.read_csv("data/processed/BGL_2k.log_structured.csv")

print("\nTimestamp examples:")
print(df["Timestamp"].head(10).to_list())

print("\nDate and time examples:")
print(df[["Date", "Time"]].head(5))

print("\nLog levels:")
print(df["Level"].value_counts(dropna=False))

print("\nAlert records:")
print(df[df["Label"] != "-"][
    ["Label", "Level", "Content", "EventTemplate"]
].head(10).to_string(index=False))

print("\nData types:")
print(df.dtypes)
