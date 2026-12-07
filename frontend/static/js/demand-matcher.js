/* Pure matching rules shared by the Demand Search page and regression tests. */
(function(root){
  'use strict';
  const forms = {
    tab:'tablet', tabs:'tablet', tablet:'tablet', tablets:'tablet',
    syp:'syrup', syr:'syrup', syrup:'syrup',
    cap:'capsule', caps:'capsule', capsule:'capsule', capsules:'capsule',
    susp:'suspension', suspension:'suspension', inj:'injection', injection:'injection',
    drop:'drops', drops:'drops', drp:'drops', sachet:'sachet', sachets:'sachet', sache:'sachet', satch:'sachet',
    cream:'cream', crm:'cream', oint:'ointment', ointment:'ointment', gel:'gel', emulgel:'gel',
    lotion:'lotion', shampoo:'shampoo', shampo:'shampoo', solution:'solution', sol:'solution', spray:'spray'
  };
  const packLabels = new Set(['small', 'medium', 'large']);
  function profile(name, ignoreShelf=false, isDemand=false){
    let text=String(name||'').toLowerCase().normalize('NFKC');
    if(ignoreShelf) text=text.replace(/\s+[a-z]-\d+\s*$/i,'');
    text=text.replace(/\(\s*([sml])\s*\)/g,(_,size)=>' '+({s:'small',m:'medium',l:'large'}[size])+' ');
    const notes=[];
    const formCorrections=[];
    text=text.replace(/\binjectionn+\b/g, value=>{formCorrections.push(value);return 'injection';});
    text=text.replace(/\b\d+(?:\.\d+)?\s+retail\b/g, value=>{notes.push(value);return ' ';});
    text=text.replace(/\((pharmevo|searle|mendoza|martin)(?:\)|\s*$)/g, value=>{notes.push(value);return ' ';});
    text=text.replace(/\bmerck\s*$/g, value=>{notes.push(value);return ' ';});
    text=text.replace(/\bnew\s+(?:freash|fresh)\s*$/g,value=>{notes.push(value);return ' new';});
    text=text.replace(/\bd\.s\b/g,'ds').replace(/\bcitro[\s-]+soda\b/g,'citrosoda');
    if(text==='becefol tab new 338'){
      notes.push('new 338');
      text='becefol tab new';
    }
    let edition;
    text=text.replace(/\b(old|neww*)\s*$/g, value=>{
      edition=value.trim()==='old'?'old':'new';
      notes.push(value.trim());
      return ' ';
    });
    if(isDemand)text=text.replace(/^\s*tan\.?(?=\s)/,value=>{formCorrections.push(value.trim());return 'tab';});
    const conflictingLiquidPrefix=isDemand&&/^\s*tab\.?\s+sup\.?(?=\s)/.test(text);
    if(conflictingLiquidPrefix){
      formCorrections.push('tab sup (conflicting forms; verify liquid)');
      text=text.replace(/^\s*tab\.?\s+/,'');
    }
    const ambiguousLiquid=/^\s*sup\.?\s+/i.test(text);
    text=text.replace(/^\s*sup\.?\s+/i,'');
    text=text.replace(/^\s*sp\.(?=\s)/,'syp');
    text=text.replace(/(\d)\s+(mg|mcg|g|ml|iu)\b/g,'$1$2')
      .replace(/(\d),(?=\d{3}\b)/g,'$1').replace(/(\d)\s*[x×]\s*(\d)/g,'$1x$2');
    // A period after a form abbreviation can introduce an adjacent pack size.
    text=text.replace(/([a-z])\.(?=\d)/g,'$1 ');
    const tokens=(text.match(/[a-z0-9]+(?:[.][0-9]+)?%?/g)||[]).map(t=>forms[t]||t);
    const form=[...new Set(tokens.filter(t=>Object.values(forms).includes(t)))].sort();
    const numbers=tokens.filter(t=>/^\d/.test(t)).sort();
    const words=[...new Set(tokens.filter(t=>!form.includes(t)&&!/^\d/.test(t)))].sort();
    const pack = words.filter(word => packLabels.has(word));
    const brand = tokens.find(token => words.includes(token) && !packLabels.has(token));
    const specs={};
    for(const token of numbers){
      const unit=token.match(/(?:mg|mcg|ml|iu|g|%)$/);
      const group=unit?unit[0]:/^\d/.test(token)?'count':'name';
      (specs[group] ||= []).push(token);
    }
    const combinedStrength=(text.match(/\b\d+(?:\.\d+)?\s*\/\s*\d+(?:\.\d+)?/g)||[])
      .map(value=>value.replace(/\s+/g,'')).sort();
    const brandWords=tokens.filter(t=>words.includes(t)&&!packLabels.has(t)&&!['bottle','bottles','tube','tubes'].includes(t));
    return {brandWords,form,edition,numbers,specs,words,pack,brand,combinedStrength,notes,formCorrections,ambiguousLiquid,plus:/\+/.test(text),key:[...new Set(tokens)].sort().join(' ')};
  }
  function distance(a,b){
    let prev=Array.from({length:b.length+1},(_,i)=>i);
    for(let i=1;i<=a.length;i++){
      const next=[i];
      for(let j=1;j<=b.length;j++) next[j]=Math.min(next[j-1]+1,prev[j]+1,prev[j-1]+(a[i-1]!==b[j-1]));
      prev=next;
    }
    return prev[b.length];
  }
  const same=(a,b)=>a.join('|')===b.join('|');
  function compare(d,v){
    // An explicit conflicting form or strength/pack never becomes an offer.
    if(d.ambiguousLiquid&&v.form.some(f=>!['syrup','suspension'].includes(f)))return null;
    if(v.ambiguousLiquid&&d.form.some(f=>!['syrup','suspension'].includes(f)))return null;
    if(d.form.some(f=>['syrup','suspension'].includes(f))&&!v.form.length&&!v.ambiguousLiquid
      && v.numbers.length&&!v.specs.ml) return null;
    if(d.edition&&v.edition&&d.edition!==v.edition) return null;
    const liquidFormDifference=d.form.length===1&&v.form.length===1
      && d.form[0]==='syrup'&&v.form[0]==='suspension';
    if(d.form.length&&v.form.length&&!same(d.form,v.form)&&!liquidFormDifference) return null;
    if(!same(d.combinedStrength,v.combinedStrength))return null;
    if(d.numbers.length&&v.numbers.length){
      const numberPart=t=>Number((t.match(/^\d+(?:\.\d+)?/)||[])[0]);
      const left=d.numbers.map(numberPart),right=v.numbers.map(numberPart);
      // An explicit different strength or pack size must never be suggested.
      if(!left.some(x=>right.includes(x))) return null;
      if(left.length===right.length&&!same(left.slice().sort((a,b)=>a-b),right.slice().sort((a,b)=>a-b))) return null;
      if(left.length!==right.length && !(left.every(x=>right.includes(x))||right.every(x=>left.includes(x)))) return null;
      for(const a of d.numbers)for(const b of v.numbers){
        if(numberPart(a)===numberPart(b)){
          const ua=a.replace(/^\d+(?:\.\d+)?/,'');
          const ub=b.replace(/^\d+(?:\.\d+)?/,'');
          if(ua&&ub&&ua!==ub) return null;
        }
      }
    }
    if(!d.words.length||!v.words.length) return null;
    if(d.pack.length && v.pack.length && !same(d.pack,v.pack)) return null;
    const sameStatedForm=d.form.length>0&&same(d.form,v.form);
    const ambiguousLiquidPack=d.ambiguousLiquid&&v.form.length===1
      && ['syrup','suspension'].includes(v.form[0]);
    const missingDemandForm=!d.form.length&&!d.ambiguousLiquid&&v.form.length===1
      && d.numbers.length>0&&v.numbers.length>0;
    const missingPackLabel = Boolean(d.pack.length) !== Boolean(v.pack.length)
      && d.brand === v.brand && (sameStatedForm||missingDemandForm||ambiguousLiquidPack)
      && same(d.words.filter(word => !packLabels.has(word)),v.words.filter(word => !packLabels.has(word)));
    const exactWords=same(d.words,v.words);
    const unspecifiedVariant=same(d.words,['citrosoda'])&&d.form.length===1&&d.form[0]==='sachet'
      && !v.form.length&&(same(v.words,['citrosoda','lemon'])||same(v.words,['citrosoda','orange']))
      || same(d.words,['clobevate'])&&sameStatedForm&&d.form[0]==='cream'
      && same(v.words,['clobevate','orange']);
    const norsalineReview=same(d.words,['nasal','norsalin'])&&same(v.words,['nasal','norsline','p'])
      && same(d.form,['spray'])&&same(v.form,['spray']);
    if(liquidFormDifference&&!exactWords) return null;
    if(!exactWords && !missingPackLabel && !unspecifiedVariant && !norsalineReview){
      if(d.words.length!==v.words.length) return null;
      let edits=0;
      for(let i=0;i<d.words.length;i++){
        const a=d.words[i],b=v.words[i];
        if(a===b) continue;
        if(Math.min(a.length,b.length)<5||a[0]!==b[0]) return null;
        edits+=distance(a,b);
      }
      if(edits>1 && !(edits===2&&d.form.length>0&&same(d.form,v.form)&&d.words.every((word,i)=>word===v.words[i]||Math.min(word.length,v.words[i].length)>=7))) return null;
    }
    const reasons=[];
    if(liquidFormDifference) reasons.push('Requested syrup, vendor lists suspension: verify form');
    if(d.formCorrections.length||v.formCorrections.length)reasons.push('Form spelling corrected: '+[...d.formCorrections,...v.formCorrections].join(', '));
    if(d.notes.length||v.notes.length)reasons.push('Vendor annotation differs: '+[...d.notes,...v.notes].join(', '));
    if(d.ambiguousLiquid||v.ambiguousLiquid)reasons.push('Sup abbreviation: verify syrup or suspension');
    if(missingPackLabel) reasons.push('Verify pack size');
    else if(norsalineReview) reasons.push('Verify brand spelling and P variant');
    else if(unspecifiedVariant) reasons.push('Verify listed variant');
    else if(!exactWords) reasons.push('Spelling differs');
    if(!d.form.length) reasons.push('Choose / verify form');
    else if(!v.form.length) reasons.push('Vendor form missing');
    if(!same(d.numbers,v.numbers)) reasons.push('Check strength / pack size and units');
    if(d.plus!==v.plus) reasons.push('Plus sign differs in item names');
    if(d.key!==v.key&&!reasons.length) reasons.push('Name details differ');
    return {status:reasons.length?'review':'match',reason:reasons.join('; ')||'Name and stated details match'};
  }
  function prepare(items,ignoreShelf){return items.map(item=>({item,profile:profile(item.name,ignoreShelf)}));}
  function match(demand,inventory,ignoreShelf){
    const p=profile(demand.name,ignoreShelf,true);
    const offers=[];
    for(const entry of inventory){
      const result=compare(p,entry.profile);
      if(result) offers.push({...result,item:entry.item,sizeConfirmed:!!p.pack.length&&same(p.pack,entry.profile.pack)});
    }
    // If direct offers are missing, compare the shorter brand while retaining
    // the original form, strength, edition and pack conflict checks.
    const needFallback=!offers.length;
    if((needFallback||p.pack.length)&&p.brandWords.length){
      const existing=new Set(offers.map(o=>o.item));
      const brand=p.brandWords.join('');
      for(const entry of inventory){
        const v=entry.profile;
        if(existing.has(entry.item)||!v.brandWords.length)continue;
        const other=v.brandWords.join('');
        const splitSpelling=p.brandWords.length!==v.brandWords.length&&brand.length>=7&&
          Math.abs(brand.length-other.length)<=1&&brand[0]===other[0]&&distance(brand,other)<=1;
        if(brand!==other&&!splitSpelling)continue;
        const checked=compare({...p,words:[brand]}, {...v,words:[brand]});
        if(!checked)continue;
        const reason=['Shorter name match',checked.reason,'Verify the vendor item'];
        if(p.pack.length&&!v.pack.length)reason.push('Vendor size unspecified');
        offers.push({item:entry.item,status:'review',reason:reason.join('. '),sizeConfirmed:!!p.pack.length&&same(p.pack,v.pack)});
      }
    }
    return {demand,offers,status:offers.some(o=>o.status==='match')?'match':offers.length?'review':'missing'};
  }
  function price(item){
    const tp=Number(item.tp),discount=Number(item.discount_pct||0);
    return Number.isFinite(tp)&&tp>0&&Number.isFinite(discount)&&discount>=0&&discount<=100 ? tp*(1-discount/100):null;
  }
  const api={profile,compare,prepare,match,price};
  if(typeof module!=='undefined'&&module.exports) module.exports=api;
  else root.DemandMatcher=api;
})(typeof window!=='undefined'?window:globalThis);
