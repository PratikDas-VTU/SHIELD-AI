import pandas as pd
import json

def main():
    df = pd.read_csv('data/features.csv')
    
    with open('models/feature_schema.json', 'r') as f:
        schema = json.load(f)
        
    feature_cols = [item['name'] for item in sorted(schema, key=lambda x: x['index'])]
    
    print("============================================================")
    print(" SHIELD FEATURE COVERAGE REPORT (VALIDATION CAMPAIGN 3)")
    print("============================================================")
    print(f"Dataset Size: {len(df)}")
    print()
    
    stats = []
    
    for col in feature_cols:
        if col not in df.columns:
            continue
            
        series = df[col]
        
        # A feature is "covered" if it is non-zero
        coverage_count = (series != 0.0).sum()
        coverage_pct = (coverage_count / len(df)) * 100
        mean_val = series.mean()
        variance = series.var()
        
        stats.append({
            'name': col,
            'coverage': coverage_pct,
            'mean': mean_val,
            'variance': variance if pd.notna(variance) else 0.0
        })
        
    # Sort by coverage descending
    stats.sort(key=lambda x: x['coverage'], reverse=True)
    
    print(f"{'Feature Name':<30} | {'Coverage %':>10} | {'Mean':>10} | {'Variance':>10}")
    print("-" * 68)
    for s in stats:
        print(f"{s['name']:<30} | {s['coverage']:>9.2f}% | {s['mean']:>10.4f} | {s['variance']:>10.4f}")
        
    print("\n============================================================")

if __name__ == "__main__":
    main()
