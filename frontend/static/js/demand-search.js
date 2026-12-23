(function(){
  'use strict';
  const $=id=>document.getElementById(id);
  let demands=[],results=[],currentFile=null,currentPasted=false,version=0,busy=false;
  let resolutionSequence=0;
  let copyOffers=[],catalog=[],pickerKey=null,pickerItems=[];
  const offerDiscounts=new Map();
  const editedQuantities=new Map();
  const selectedOffers=new Map(),vendorPhones=new Map();
  let suppliers=[];
  const billingTransferKey='billmate-demand-billing-selection';
  const demandOwner=document.querySelector('main.demand').dataset.owner;
  const status=text=>{$('demandStatus').textContent=text;};
  function controls(){
    $('runDemand').disabled=busy||!demands.length;
    $('inventoryInstead').disabled=busy||!currentFile||!/\.html?$/i.test(currentFile.name);
    $('clearDemand').disabled=busy||(!demands.length&&!currentFile&&!$('pastedDemand').value.trim());
    $('demandFile').disabled=busy;
    $('pastedDemand').disabled=busy;
    $('loadTextDemand').disabled=busy||!$('pastedDemand').value.trim();
    $('ignoreShelf').disabled=busy;
  }
  function parseHtml(text){
    // Detached document: uploaded scripts and styles never enter the app.
    const doc=new DOMParser().parseFromString(text,'text/html');
    const rows=[];
    for(const table of doc.querySelectorAll('table')){
      let columns=null;
      for(const tr of table.querySelectorAll('tr')){
        if(tr.closest('table')!==table) continue;
        const cells=Array.from(tr.children).filter(c=>/^(TD|TH)$/.test(c.tagName));
        const values=cells.map(c=>c.textContent.replace(/\s+/g,' ').trim());
        const headers=values.map(v=>v.toLowerCase());
        const name=headers.findIndex(v=>/^(item\s*name|product\s*name|description|item|product)$/.test(v));
        if(name>=0){columns={name,code:headers.findIndex(v=>/^(?:item\s*)?code$/.test(v)),box:headers.indexOf('box'),pcs:headers.indexOf('pcs'),tp:headers.findIndex(v=>/^(?:tp|t\.?p\.?|tp\s*rate|trade\s*price|purchase\s*(?:price|rate))$/.test(v)),retail:headers.findIndex(v=>/^(?:retail(?:\s*price)?|mrp|sale\s*price)$/.test(v)),discount:headers.findIndex(v=>/^(?:disc(?:ount)?\s*%?|discount\s*rate)$/.test(v)),bonus:headers.findIndex(v=>/^(?:bonus|bonus\s*(?:%|rate))$/.test(v))};continue;}
        if(!columns||!cells.length||cells.some(c=>c.querySelector('table'))) continue;
        const item=values[columns.name];
        if(!item||!/[a-z]/i.test(item)||cells.length<=columns.name||/^(total|grand total|sub total)\b/i.test(item)) continue;
        if(cells.some(c=>c.querySelector('input,button,select'))) continue;
        const readPrice=index=>{
          const match=(index>=0?values[index]||'':'').replace(/,/g,'').match(/\d+(?:\.\d+)?/);
          const price=match?Number(match[0]):0;
          return Number.isFinite(price)&&price>0?price:null;
        };
        const discountText=columns.discount>=0?values[columns.discount]||'':'';
        const discountMatch=discountText.match(/^\s*(\d+(?:\.\d+)?)\s*%?/);
        rows.push({name:item,code:columns.code>=0?values[columns.code]||'':'',box:columns.box>=0?values[columns.box]||'':'',pcs:columns.pcs>=0?values[columns.pcs]||'':'',tp:readPrice(columns.tp),retail:readPrice(columns.retail),discount_pct:discountMatch?Number(discountMatch[1]):null,bonus:columns.bonus>=0?values[columns.bonus]||'':''});
      }
    }
    if(!rows.length) throw Error('No demand items found. Use an HTML table with an Item Name column.');
    if(rows.length>2000) throw Error('Please split this demand into files of no more than 2,000 items.');
    return rows;
  }
  async function load(file,pasted=false,restored=false){
    const ticket=++version;
    $('pastedDemandError').textContent='';
    offerDiscounts.clear();
    demands=[];results=[];catalog=[];currentFile=file||null;currentPasted=pasted;
    editedQuantities.clear();selectedOffers.clear();updateSelectionPanel();
    $('selectedDemandFile').hidden=!file;
    $('selectedDemandFile').textContent=file?(pasted?'Pasted text demand':`Attached demand file: ${file.name} (${(file.size/1024).toFixed(1)} KB)`):'';
    $('demandResults').hidden=true;$('demandPreview').hidden=true;controls();
    if(!file){status('No demand loaded.');return;}
    try{
      if(!/\.(?:html?|txt|pdf)$/i.test(file.name)) throw Error('Choose an HTM, HTML, TXT, or PDF demand file.');
      const isPdf=/\.pdf$/i.test(file.name);
      if(file.size>(isPdf?8:4)*1024*1024) throw Error(`Maximum ${isPdf?'PDF ':''}file size is ${isPdf?8:4} MB.`);
      status(isPdf?'Extracting demand from PDF…':'Reading demand…');
      let content,structuredRows=null;
      if(isPdf){
        const fd=new FormData();fd.append('file',file);
        const r=await fetch('/api/demand/pdf-text',{method:'POST',body:fd});
        const data=await r.json();
        if(!r.ok) throw Error(data.error||'Could not read this PDF.');
        content=data.text||'';
        if(Array.isArray(data.rows)&&data.rows.length)structuredRows=data.rows;
      } else content=await file.text();
      const parsed=structuredRows||(/\.(?:txt|pdf)$/i.test(file.name)?DemandTextParser.parse(content,{detectTrailingCounts:!isPdf}):parseHtml(content));
      if(ticket!==version) return;
      demands=parsed;
      let saved=true;
      if(!restored){
        try{await ShareStore.saveDemand(file,demandOwner);}
        catch(e){saved=false;}
      }
      if(ticket!==version)return;
      if(pasted)$('pastedDemand').value=content;
      $('previewRows').innerHTML=demands.map(d=>`<tr><td>${esc(d.code)}</td><td>${esc(d.name)}</td><td>${esc(d.qty?`${d.qty}${d.required?' · Lazmi':''}`:'')}</td><td>${esc(d.box)}</td><td>${esc(d.pcs)}</td><td>${d.tp?esc(Number(d.tp).toFixed(2)):'—'}</td><td>${d.retail?esc(Number(d.retail).toFixed(2)):'—'}</td><td>${d.discount_pct==null?'—':esc(`${d.discount_pct}%`)}</td></tr>`).join('');
      $('demandPreview').hidden=false;
      status(`${pasted?'Pasted demand':file.name} — ${demands.length} demand items ready. Tap Run Search.${saved?'':' This device could not save the demand for later.'}`);
    }catch(e){
      if(ticket===version){
        if(pasted){
          status('Text demand could not be loaded.');
          $('pastedDemandError').textContent=e.message;
        }else status(e.message);
      }
    }
    controls();
  }
  $('demandFile').addEventListener('change',async e=>{
    if(!e.target.files.length)return;
    await ShareStore.clearPendingSharedFile();
    await load(e.target.files[0]);
  });
  $('pastedDemand').addEventListener('input',()=>{
    $('pastedDemandError').textContent='';
    controls();
  });
  $('loadTextDemand').addEventListener('click',async()=>{
    const text=$('pastedDemand').value;
    if(!text.trim()||busy)return;
    await ShareStore.clearPendingSharedFile();
    $('demandFile').value='';
    await load(new File([text],'Pasted demand.txt',{type:'text/plain'}),true);
  });
  $('ignoreShelf').addEventListener('change',()=>{
    $('demandResults').hidden=true;
    if(demands.length) status('Matching option changed. Tap Run Search to update results.');
  });
  $('clearDemand').addEventListener('click',async()=>{
    await load(null);
    $('demandFile').value='';$('pastedDemand').value='';
    try{await Promise.all([ShareStore.clearPendingSharedFile(),ShareStore.clearDemand()]);}
    catch(e){status('Demand cleared here, but could not be removed from device storage. Please try Clear again.');}
    controls();
  });
  $('inventoryInstead').addEventListener('click',async()=>{
    if(!currentFile)return;
    busy=true;controls();
    try{await ShareStore.savePendingSharedFile(currentFile);location.assign('/items?shared=1&destination=inventory');}
    catch(e){status('Could not transfer the file. Please open Items and select Import File.');busy=false;controls();}
  });
  $('runDemand').addEventListener('click',async()=>{
    if(busy||!demands.length)return;
    busy=true;controls();$('demandResults').hidden=true;
    status('Loading all vendor inventory…');
    try{
      const response=await fetch('/api/items',{cache:'no-store',headers:{Accept:'application/json'}});
      if(!response.ok||response.redirected) throw Error('Could not load inventory. Sign in again if your session expired, then retry.');
      let inventory=await response.json();
      if(!Array.isArray(inventory))throw Error('Could not read inventory. Please retry.');
      if(document.querySelector('main.demand').dataset.guest==='true'){
        const local=JSON.parse(localStorage.getItem('g_items')||'[]');
        inventory=[...local,...inventory.filter(s=>!local.some(l=>l.name.toLowerCase()===s.name.toLowerCase()&&String(l.vendor||'').toLowerCase()===String(s.vendor||'').toLowerCase()))];
      }
      const ignore=$('ignoreShelf').checked;
      const nextResults=[];
      const prepared=DemandMatcher.prepare(inventory,ignore);
      for(let i=0;i<demands.length;i++){
        nextResults.push(DemandMatcher.match(demands[i],prepared,ignore));
        if(i%10===0){status(`Searching ${i+1} of ${demands.length} demand items…`);await new Promise(resolve=>setTimeout(resolve,0));}
      }
      restoreDemandEdits(nextResults,inventory);
      catalog=inventory;
      $('demandPreview').open=false;$('demandResults').hidden=false;
      status(`Search complete across ${inventory.length} inventory entries. No inventory was changed.`);
      $('resultFilter').value=results.some(r=>r.offers.length)?'found':'missing';
      updateSelectionPanel();
      render();
      requestAnimationFrame(()=>$('demandResults').scrollIntoView({block:'start',behavior:'smooth'}));
    }catch(e){status(e.message||'Search failed. Please retry.');}
    finally{busy=false;controls();}
  });
  function inventoryKey(item){
    return JSON.stringify([item.id??null,item.code,item.name,item.vendor,item.vendor_code,item.vendor_list_no]);
  }
  function restoreDemandEdits(nextResults,inventory){
    const byItem=new Map(inventory.map(item=>[inventoryKey(item),item]));
    const saved=[];
    for(const [row,old] of results.entries()){
      const next=nextResults[row];
      if(!next)continue;
      for(const [index,offer] of old.offers.entries()){
        const key=`${row}:${index}`;
        if(!old.resolvedOrder&&!offer.manual&&!editedQuantities.has(key)&&!offerDiscounts.has(key)&&!selectedOffers.has(key))continue;
        const item=byItem.get(inventoryKey(offer.item));
        if(!item)continue;
        let slot=next.offers.findIndex(candidate=>candidate.item===item);
        if(slot<0&&(old.resolvedOrder||offer.manual))slot=next.offers.push({...offer,item})-1;
        if(slot>=0){
          next.resolvedOrder=old.resolvedOrder;
          saved.push([key,`${row}:${slot}`]);
        }
      }
      if(!old.offers.length&&!next.offers.length)saved.push([`${row}:missing`,`${row}:missing`]);
      next.status=next.offers.some(o=>o.status==='match')?'match':next.offers.length?'review':'missing';
    }
    const edits=saved.map(([from,key])=>({key,qty:editedQuantities.get(from),discount:offerDiscounts.get(from),marked:selectedOffers.has(from)}));
    results=nextResults;
    editedQuantities.clear();offerDiscounts.clear();selectedOffers.clear();
    for(const {key,qty,discount,marked} of edits){
      if(qty!==undefined)editedQuantities.set(key,qty);
      if(discount!==undefined)offerDiscounts.set(key,discount);
      if(marked)selectKey(key);
    }
  }
  const money=v=>v==null||!Number.isFinite(Number(v))?'—':Number(v).toFixed(2);
  const tpValue=v=>v==null||v===''||!Number.isFinite(Number(v))?Infinity:Number(v);
  const demandQty=d=>[d.qty,d.box&&`${d.box} box`,d.pcs&&`${d.pcs} pcs`,d.required&&'Lazmi'].filter(Boolean).join(' · ')||'—';
  const markedCopyReduction=()=>{
    const raw=$('markedCopyReduction').value.trim();
    const value=raw===''?0:Number(raw);
    return Number.isFinite(value)&&value>=0&&value<=100?value:null;
  };
  const discountForCopy=(v,reduction=0)=>v==null||v===''||!Number.isFinite(Number(v))?'Discount not specified':`${Number(Math.max(0,Number(v)-reduction).toFixed(4))}%`;
  const offerCopyText=(offer,reduction=0)=>`${String(offer.item.name||'').trim()}-----${discountForCopy(offer.item.vendor_discount_pct,reduction)}`;
  const perOfferDiscountsEnabled=()=>$('enableDemandMarks').checked&&$('adjustOfferDiscounts').checked;
  function copyReductionFor(offer,key){
    const reduction=markedCopyReduction()??0;
    const original=Number(offer.item.vendor_discount_pct);
    return offerDiscounts.has(key)
      ?original-offerDiscounts.get(key):reduction;
  }
  function offerDiscountControls(offer,key){
    const raw=offer.item.vendor_discount_pct,original=Number(raw);
    if(!perOfferDiscountsEnabled()||raw==null||raw===''||!Number.isFinite(original)||original<0||original>100)return '';
    const value=Number(Math.max(0,original-copyReductionFor(offer,key)).toFixed(4));
    return `<div class="offer-discount-controls"><span>Offer to customer</span><div><button type="button" data-discount-key="${key}" data-discount-step="-1" aria-label="Decrease customer offer for ${esc(offer.item.name)} from ${esc(offer.item.vendor||'unspecified vendor')}" ${value<=0?'disabled':''}>−</button><output aria-live="polite">${value}%</output><button type="button" data-discount-key="${key}" data-discount-step="1" aria-label="Increase customer offer for ${esc(offer.item.name)} from ${esc(offer.item.vendor||'unspecified vendor')}" ${value>=original?'disabled':''}>+</button></div></div>`;
  }
  const missingOffer=demand=>({status:'missing',item:{name:demand.name,vendor:'',discount_pct:null}});
  function selectionKeys(kind){
    return results.flatMap((result,dIndex)=>result.offers.length
      ?kind==='missing'?[]:result.offers.map((_,oIndex)=>`${dIndex}:${oIndex}`)
      :kind==='found'?[]:[`${dIndex}:missing`]);
  }
  function selectKey(key){
    if(selectedOffers.has(key))return;
    const [dIndex,offerIndex]=key.split(':');
    const result=results[Number(dIndex)];
    if(!result)return;
    const offer=offerIndex==='missing'&&!result.offers.length
      ?missingOffer(result.demand):result.offers[Number(offerIndex)];
    if(!offer)return;
    selectedOffers.set(key,{demand:result.demand,offer,qty:editedQuantities.get(key)??initialQty(result.demand)});
    const vendor=String(offer.item.vendor||'').trim();
    if(vendor&&!vendorPhones.has(vendor)){
      const supplier=suppliers.find(s=>String(s.name||'').trim().toLowerCase()===vendor.toLowerCase());
      if(supplier)vendorPhones.set(vendor,String(supplier.phone||''));
    }
  }
  function offerLetter(index){
    let letters='';
    for(let n=index+1;n>0;n=Math.floor((n-1)/26))letters=String.fromCharCode(97+(n-1)%26)+letters;
    return letters;
  }
  function pickerButton(key,name){
    return `<button type="button" class="item-picker-trigger" data-pick-key="${key}" aria-haspopup="dialog" aria-label="Change item or supplier for ${esc(name)}">${esc(name)}</button>`;
  }
  function showPickerOptions(){
    const [row,slot]=pickerKey.split(':');
    const result=results[row],current=result.offers[slot]?.item;
    const words=$('offerQuery').value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    const candidates=new Set(current?[current]:[]);
    for(const offer of result.offers)candidates.add(offer.item);
    pickerItems=[];
    function add(item){
      const searchable=[item.name,item.code,item.vendor,item.vendor_code,item.vendor_list_no].join(' ').toLowerCase();
      if(words.every(word=>searchable.includes(word)))pickerItems.push(item);
    }
    for(const item of candidates)add(item);
    if(words.length){
      for(const item of catalog){
        if(pickerItems.length>=60)break;
        if(!candidates.has(item))add(item);
      }
    }
    $('offerChoices').innerHTML=pickerItems.map((item,index)=>{
      const sibling=result.offers.findIndex(o=>o.item===item);
      const alreadyMarked=item!==current&&selectedOffers.has(`${row}:${sibling}`);
      return `<button type="button" data-choice="${index}" ${alreadyMarked?'disabled':''}><strong>${esc(item.name)}</strong><small>${item===current?'Current offer · ':alreadyMarked?'Already marked · ':''}${esc(item.vendor||'No vendor')}${item.vendor_list_no?' · List '+esc(item.vendor_list_no):''} · TP ${money(item.tp)} · Supplier discount ${item.vendor_discount_pct==null?'—':money(item.vendor_discount_pct)+'%'}</small></button>`;
    }).join('')|| (words.length?'No matching inventory items.':'Search inventory to choose an item.');
  }
  $('resultRows').addEventListener('click',event=>{
    const trigger=event.target.closest('[data-pick-key]');
    if(!trigger)return;
    pickerKey=trigger.dataset.pickKey;
    $('offerQuery').value='';
    showPickerOptions();
    $('offerPicker').showModal();
    $('offerQuery').focus();
  });
  $('offerQuery').addEventListener('input',showPickerOptions);
  $('closeOfferPicker').addEventListener('click',()=>$('offerPicker').close());
  $('offerChoices').addEventListener('click',event=>{
    const choice=event.target.closest('button[data-choice]');
    if(!choice||choice.disabled)return;
    const [row,slot]=pickerKey.split(':');
    const result=results[row],index=slot==='missing'?0:Number(slot);
    const item=pickerItems[Number(choice.dataset.choice)],previous=result.offers[index];
    $('offerPicker').close();
    if(previous?.item===item)return;
    const sibling=result.offers.findIndex(o=>o.item===item);
    const replacement=sibling>=0?result.offers[sibling]:{item,manual:true,status:'review',reason:'Manually selected. Verify medicine name, form, strength and pack size.'};
    if(sibling>=0){
      result.offers[sibling]=previous;
      offerDiscounts.delete(`${row}:${sibling}`);
    }
    result.offers[index]=replacement;
    result.status=result.offers.some(o=>o.status==='match')?'match':'review';
    const key=`${row}:${index}`;
    if(key!==pickerKey&&editedQuantities.has(pickerKey)){
      editedQuantities.set(key,editedQuantities.get(pickerKey));
      editedQuantities.delete(pickerKey);
    }
    offerDiscounts.delete(pickerKey);
    if(selectedOffers.delete(pickerKey))selectKey(key);
    const filter=$('resultFilter');
    if(slot==='missing')result.resolvedOrder=++resolutionSequence;
    if(filter.value==='missing')result.showInMissingView=true;
    else if(['match','review'].includes(filter.value)&&filter.value!==replacement.status)filter.value=replacement.status;
    render();
    updateSelectionPanel();
    const trigger=$('resultRows').querySelector(`[data-pick-key="${key}"]`);
    if(trigger){
      trigger.focus({preventScroll:true});
      if(filter.value!=='missing')requestAnimationFrame(()=>trigger.closest('tr').scrollIntoView({block:'center',behavior:'instant'}));
    }
  });
  function render(){
    const counts={match:0,review:0,missing:0};
    results.forEach(r=>counts[r.status]++);
    const found=results.filter(r=>r.offers.length).length;
    const offers=results.reduce((total,r)=>total+r.offers.length,0);
    const matchItems=results.filter(r=>r.offers.some(o=>o.status==='match')).length;
    const reviewItems=results.filter(r=>r.offers.some(o=>o.status==='review')).length;
    $('resultSummary').textContent=`${results.length} demand items · ${found} found (${offers} vendor offers) · ${counts.missing} not found`;
    for(const [value,label,count] of [['found','Found offers',found],['all','All demand items',results.length],['match','Matching offers',matchItems],['review','Needs review',reviewItems],['missing','Not found',counts.missing]]){
      $('resultFilter').querySelector(`option[value="${value}"]`).textContent=`${label} (${count})`;
    }
    const filter=$('resultFilter').value,sort=$('resultSort').value;
    const rows=[];
    $('copyFeedback').textContent='';
    copyOffers=[];
    let visibleItems=0,visibleOffers=0;
    const orderedResults=[...results.entries()];
    if(filter==='found')orderedResults.sort((a,b)=>(b[1].resolvedOrder||0)-(a[1].resolvedOrder||0));
    for(const [dIndex,result] of orderedResults){
      let offers=result.offers.slice();
      if(filter==='found'&&!offers.length)continue;
      if(filter==='missing'&&offers.length&&!result.showInMissingView)continue;
      if(filter==='match'||filter==='review') offers=offers.filter(o=>o.status===filter);
      if(!offers.length&&filter!=='all'&&!(filter==='missing'&&result.status==='missing'))continue;
      visibleItems++;visibleOffers+=offers.length;
      offers.sort((a,b)=>{
        if(Boolean(a.sizeConfirmed)!==Boolean(b.sizeConfirmed))return a.sizeConfirmed?-1:1;
        if(a.status!==b.status) return a.status==='match' ? -1 : 1;
        if(sort==='vendor')return String(a.item.vendor||'').localeCompare(String(b.item.vendor||''));
        if(sort==='discount')return (b.item.vendor_discount_pct??-Infinity)-(a.item.vendor_discount_pct??-Infinity);
        return tpValue(a.item.tp)-tpValue(b.item.tp);
      });
      if(!offers.length){
        const key=`${dIndex}:missing`;
        rows.push(`<tr class="group-start"><td class="mark-col" data-label="Mark"><input class="mark-offer" type="checkbox" data-offer-key="${key}" aria-label="Mark ${esc(result.demand.name)} as not in Inventory" ${selectedOffers.has(key)?'checked':''}></td><td class="offer-number" data-label="No.">${visibleItems}</td><td class="names" data-label="Demand item name">${esc(result.demand.name)}</td><td class="names" data-label="Vendor item name">${pickerButton(key,"Not found")}</td><td class="offer-vendor" data-label="Vendor">—</td><td class="offer-discount" data-label="Supplier discount %">—</td><td class="offer-bonus" data-label="Bonus">—</td><td class="offer-tp" data-label="TP">${money(result.demand.tp)}</td><td class="offer-qty" data-label="Demand qty">${quantityField(key,result.demand)}</td><td class="offer-verification" data-label="Verification">Use supplied code and price in Billing</td></tr>`);continue;
      }
      offers.forEach((o,i)=>{
        const key=`${dIndex}:${result.offers.indexOf(o)}`;
        const copyIndex=copyOffers.push(offerCopyText(o,offerDiscounts.has(key)||perOfferDiscountsEnabled()?copyReductionFor(o,key):0))-1;
        rows.push(`<tr class="${i===0?'group-start':''}"><td class="mark-col" data-label="Mark"><input class="mark-offer" type="checkbox" data-offer-key="${key}" aria-label="Mark ${esc(o.item.name)} from ${esc(o.item.vendor||'unspecified vendor')}" ${selectedOffers.has(key)?'checked':''}></td><td class="offer-number" data-label="No.">${visibleItems}.${offerLetter(i)}</td><td class="names" data-label="Demand item name">${esc(result.demand.name)}</td><td class="names" data-label="Vendor item name">${pickerButton(key,o.item.name)}<button type="button" class="copy-offer" data-copy-offer="${copyIndex}" aria-label="Copy ${esc(o.item.name)} and discount">Copy</button>${offerDiscountControls(o,key)}</td><td class="offer-vendor" data-label="Vendor">${esc(o.item.vendor||'Not specified')}</td><td class="offer-discount" data-label="Supplier discount %">${money(o.item.vendor_discount_pct)}</td><td class="offer-bonus" data-label="Bonus">${esc(o.item.bonus_text||'—')}</td><td class="offer-tp" data-label="TP">${money(o.item.tp)}</td><td class="offer-qty" data-label="Demand qty">${quantityField(key,result.demand)}</td><td class="offer-verification" data-label="Verification"><div class="${o.status==='review'?'review':''}"><strong>${o.status==='review'?'Needs review':'Matching details'}</strong><p class="note">${filter==='missing'&&result.showInMissingView?'Added to Found offers. ':''}${esc(o.reason)}</p>${o.item.bonus_text?`<p class="note bonus-detail">Bonus: ${esc(o.item.bonus_text)}</p>`:''}</div></td></tr>`);
      });
    }
    $('visibleResultCount').textContent=`Showing ${visibleItems} demand item${visibleItems===1?'':'s'}${visibleOffers?` and ${visibleOffers} vendor offer${visibleOffers===1?'':'s'}`:''} below.`;
    $('resultRows').innerHTML=rows.join('')||'<tr><td class="empty-results" colspan="10">No results in this view.</td></tr>';
  }
  const validQty=value=>value!==''&&Number.isFinite(Number(value))&&Number(value)>0&&Number(value)<=10000;
  function initialQty(d){
    // Box and Pcs together need an explicit unit choice before billing.
    if(d.box&&d.pcs)return '';
    return String(d.qty||d.box||d.pcs||'');
  }
  function quantityField(key,demand){
    const qty=editedQuantities.get(key)??initialQty(demand);
    const context=demand.box||demand.pcs||demand.required ? `<small>${esc(demandQty(demand))}</small>` : '';
    return `<input type="number" min="0" max="10000" step="any" inputmode="decimal" enterkeyhint="done" data-offer-qty="${key}" value="${esc(qty)}" aria-label="Demand quantity for ${esc(demand.name)}">${context}`;
  }
  function updateSelectionPanel(){
    const enabled=$('enableDemandMarks').checked;
    document.querySelector('main.demand').classList.toggle('selecting',enabled);
    $('selectedOffersPanel').hidden=!enabled;
    $('jumpToMarked').hidden=!enabled;
    $('bulkMarkControls').hidden=!enabled;
    for(const [kind,id,label] of [['found','markAllFound','found offers'],['missing','markAllMissing','not found items']]){
      const keys=selectionKeys(kind),checked=keys.filter(key=>selectedOffers.has(key)).length;
      const input=$(id);
      input.disabled=!keys.length;
      input.checked=!!keys.length&&checked===keys.length;
      input.indeterminate=checked>0&&checked<keys.length;
      input.nextElementSibling.textContent=`Select all ${label} (${keys.length})`;
    }
    $('markedCopyOptions').hidden=!enabled;
    $('copyMarkedOffers').hidden=!enabled;
    $('copyMarkedOffers').disabled=!enabled||!selectedOffers.size||markedCopyReduction()===null;
    if(!enabled)return;
    const entries=[...selectedOffers.entries()];
    const missing=entries.filter(([,s])=>s.offer.status==='missing').length;
    $('selectedOffersCount').textContent=entries.length
      ?`${entries.length} item${entries.length===1?'':'s'} marked${missing?` (${missing} not in Inventory)`:''}. Confirm any “Needs review” match before proceeding.`
      :'Mark the items you want. Items not found in Inventory will be added to Billing for manual pricing.';
    $('reviewInBilling').disabled=!entries.length||entries.some(([,s])=>!validQty(s.qty));
    $('selectedOffersList').innerHTML=entries.map(([key,s])=>`<div class="selected-row"><span>${s.offer.status==='missing'?`<strong>${esc(s.demand.name)}</strong> · Not in Inventory; set price in Billing`:`${esc(s.demand.name)} → <strong>${esc(s.offer.item.name)}</strong> · ${esc(s.offer.item.vendor||'Vendor missing')}${s.offer.status==='review'?' · Needs review':''}`}${(offerDiscounts.get(key)??s.demand.discount_pct)==null?'':` · Customer discount ${esc(offerDiscounts.get(key)??s.demand.discount_pct)}%`}${s.demand.required?' · Lazmi':''}</span><label>Qty <input type="number" min="0.01" max="10000" step="any" inputmode="decimal" enterkeyhint="done" data-offer-qty="${key}" value="${esc(s.qty)}" aria-label="Quantity for ${esc(s.offer.item.name)}"></label></div>`).join('');
    const groups=new Map();
    for(const [,s] of entries){
      const vendor=String(s.offer.item.vendor||'').trim();
      if(vendor){if(!groups.has(vendor))groups.set(vendor,[]);groups.get(vendor).push(s);}
    }
    $('selectedVendorList').innerHTML=[...groups].map(([vendor,list])=>`<div class="vendor-send"><strong>${esc(vendor)} · ${list.length} item${list.length===1?'':'s'}</strong><p class="muted note">WhatsApp message will include these items and their selected quantities.</p><div class="controls"><label>Vendor phone (optional) <input type="tel" inputmode="tel" placeholder="Country code + number" data-vendor-phone="${esc(vendor)}" value="${esc(vendorPhones.get(vendor)||'')}"></label><button type="button" class="btn btn-outline" data-copy-vendor="${esc(vendor)}" ${list.some(s=>!validQty(s.qty))?'disabled':''}>Copy order text</button><button type="button" class="btn btn-outline" data-send-vendor="${esc(vendor)}" ${list.some(s=>!validQty(s.qty))?'disabled':''}>WhatsApp this vendor</button></div></div>`).join('');
  }
  $('enableDemandMarks').addEventListener('change',()=>{
    if(!$('enableDemandMarks').checked){selectedOffers.clear();}
    updateSelectionPanel();render();
    if($('enableDemandMarks').checked){
      fetch('/api/suppliers').then(r=>r.ok?r.json():[]).then(list=>{
        suppliers=list;
        for(const selected of selectedOffers.values()){
          const vendor=String(selected.offer.item.vendor||'').trim();
          const supplier=list.find(s=>String(s.name||'').trim().toLowerCase()===vendor.toLowerCase());
          if(vendor&&supplier&&!vendorPhones.has(vendor))vendorPhones.set(vendor,String(supplier.phone||''));
        }
        for(const input of $('selectedVendorList').querySelectorAll('input[data-vendor-phone]')){
          if(!input.value)input.value=vendorPhones.get(input.dataset.vendorPhone)||'';
        }
      }).catch(()=>{});
    }
  });
  for(const [kind,id] of [['found','markAllFound'],['missing','markAllMissing']]){
    $(id).addEventListener('change',e=>{
      if(!$('enableDemandMarks').checked)return;
      for(const key of selectionKeys(kind)){
        if(e.target.checked)selectKey(key);
        else selectedOffers.delete(key);
      }
      updateSelectionPanel();render();
    });
  }
  $('resultRows').addEventListener('change',e=>{
    const mark=e.target.closest('input[data-offer-key]');
    if(!mark)return;
    const key=mark.dataset.offerKey;
    if(mark.checked)selectKey(key);
    else selectedOffers.delete(key);
    updateSelectionPanel();
  });
  const demandPage=document.querySelector('main.demand');
  const qtySelector='input[data-offer-qty]';
  let finishedRow=null;
  function finishQuantity(input){
    const row=input.closest('tr,.selected-row');
    intentionalTarget=null;
    finishedRow=row;
    row.tabIndex=-1;
    row.focus({preventScroll:true});
  }
  // A tap or physical keyboard navigation can intentionally start another edit.
  let intentionalTarget=null;
  demandPage.addEventListener('pointerdown',e=>{
    finishedRow=null;
    intentionalTarget=e.target.closest('label')?.control||e.target;
  },true);
  demandPage.addEventListener('keydown',e=>{
    if(e.key==='Tab'){finishedRow=null;intentionalTarget='tab';return;}
    if(e.key!=='Enter'||e.isComposing||!e.target.matches(qtySelector))return;
    e.preventDefault();
    finishQuantity(e.target);
  });
  // Some mobile keyboards advance native focus without delivering an Enter key.
  demandPage.addEventListener('focusin',e=>{
    const intentional=intentionalTarget===e.target||intentionalTarget==='tab';
    intentionalTarget=null;
    if(!e.target.matches(qtySelector)||intentional)return;
    if(e.relatedTarget?.matches(qtySelector)){finishQuantity(e.relatedTarget);return;}
    if(finishedRow?.isConnected)finishedRow.focus({preventScroll:true});
  });
  document.querySelector('main.demand').addEventListener('input',e=>{
    const input=e.target.closest('input[data-offer-qty]');
    if(!input)return;
    editedQuantities.set(input.dataset.offerQty,input.value);
    const selected=selectedOffers.get(input.dataset.offerQty);
    if(!selected)return;
    selected.qty=input.value;
    const otherList=input.closest('#selectedOffersList')?$('resultRows'):$('selectedOffersList');
    const otherInput=otherList.querySelector(`input[data-offer-qty="${input.dataset.offerQty}"]`);
    if(otherInput)otherInput.value=input.value;
    const invalid=[...selectedOffers.values()].some(s=>!validQty(s.qty));
    $('reviewInBilling').disabled=invalid;
    for(const button of $('selectedVendorList').querySelectorAll('button[data-send-vendor],button[data-copy-vendor]')){
      const vendor=button.dataset.sendVendor||button.dataset.copyVendor;
      button.disabled=[...selectedOffers.values()].some(s=>String(s.offer.item.vendor||'').trim()===vendor&&!validQty(s.qty));
    }
  });
  $('selectedVendorList').addEventListener('change',e=>{
    const input=e.target.closest('input[data-vendor-phone]');
    if(input)vendorPhones.set(input.dataset.vendorPhone,input.value.trim());
  });
  function vendorOrder(vendor){
    const entries=[...selectedOffers.values()].filter(s=>String(s.offer.item.vendor||'').trim()===vendor);
    if(!entries.length||entries.some(s=>!validQty(s.qty)))return null;
    return [`Order request for ${vendor}`, '',...entries.map((s,i)=>`${i+1}. ${s.offer.item.name} ×${s.qty}${s.demand.required?' (lazmi)':''}${s.offer.status==='review'?` — check against ${s.demand.name}`:''}`)].join('\n');
  }
  $('selectedVendorList').addEventListener('click',async e=>{
    const button=e.target.closest('button[data-send-vendor],button[data-copy-vendor]');
    if(!button)return;
    const vendor=button.dataset.sendVendor||button.dataset.copyVendor;
    const message=vendorOrder(vendor);
    if(!message)return;
    if(button.dataset.copyVendor){
      try{
        if(!await copyText(message))throw Error('Copy failed');
        button.textContent='Copied!';
        setTimeout(()=>{if(button.isConnected)button.textContent='Copy order text';},2000);
      }catch(error){$('selectedOffersCount').textContent='Could not copy the vendor order. Please try WhatsApp instead.';}
      return;
    }
    let phone=String(vendorPhones.get(vendor)||'').replace(/\D/g,'');
    if(/^03\d{9}$/.test(phone))phone='92'+phone.slice(1);
    if(phone&&!/^\d{8,15}$/.test(phone)){
      $('selectedOffersCount').textContent='Enter a valid vendor phone with country code, or leave it blank to choose a WhatsApp contact.';
      return;
    }
    const url=`https://wa.me/${phone}?text=${encodeURIComponent(message)}`;
    const chat=window.open(url,'_blank');
    if(chat)chat.opener=null;
    else{
      $('selectedOffersCount').textContent='WhatsApp could not open. Allow pop-ups or use Copy order text.';
    }
  });
  $('reviewInBilling').addEventListener('click',()=>{
    const entries=[...selectedOffers.entries()];
    if(!entries.length||entries.some(([,s])=>!validQty(s.qty)))return;
    DemandBillingTarget.open(target=>{
      try{
        sessionStorage.setItem(billingTransferKey,JSON.stringify(entries.map(([key,s])=>({item:s.offer.item,qty:Number(s.qty),demandName:s.demand.name,customerDiscount:offerDiscounts.get(key)??s.demand.discount_pct??null,customerBonus:s.demand.bonus||'',required:!!s.demand.required,review:s.offer.status==='review',missing:s.offer.status==='missing',code:s.offer.status==='missing'?s.demand.code||'':'',tp:s.offer.status==='missing'?s.demand.tp??null:null,retail:s.offer.status==='missing'?s.demand.retail??null:null}))));
        const params=new URLSearchParams({demand_selection:'1'});
        if(target==='new')params.set('demand_new','1');
        else params.set('edit',target);
        location.assign('/billing?'+params.toString());
      }catch(e){$('selectedOffersCount').textContent='Could not prepare Billing on this device. Please try again.';}
    });
  });
  $('adjustOfferDiscounts').addEventListener('change',()=>{
    render();
  });
  $('markedCopyReduction').addEventListener('input',()=>{
    const reduction=markedCopyReduction();
    $('copyMarkedOffers').disabled=!$('enableDemandMarks').checked||!selectedOffers.size||reduction===null;
    $('markedCopyReduction').setAttribute('aria-invalid',String(reduction===null));
    $('markedCopyExample').textContent=reduction===null?'Enter a reduction from 0 to 100.':`Example: vendor 4% → copied ${Number(Math.max(0,4-reduction).toFixed(4))}%. Individual edits take priority.`;
    render();
  });
  $('copyMarkedOffers').addEventListener('click',async()=>{
    if(!$('enableDemandMarks').checked||!selectedOffers.size)return;
    const entries=[...selectedOffers.entries()].sort(([a],[b])=>{
      const [ad,ao]=a.split(':'),[bd,bo]=b.split(':');
      return Number(ad)-Number(bd)||(ao==='missing'?-1:bd==='missing'?1:Number(ao)-Number(bo));
    });
    const reduction=markedCopyReduction();
    if(reduction===null)return;
    const value=entries.map(([key,selected])=>offerCopyText(selected.offer,copyReductionFor(selected.offer,key))).join('\n');
    const button=$('copyMarkedOffers');
    try{
      if(!await copyText(value))throw Error('Copy failed');
      button.textContent=`Copied ${entries.length} offer${entries.length===1?'':'s'}!`;
      $('copyFeedback').textContent=`Copied ${entries.length} marked item${entries.length===1?'':'s'}${perOfferDiscountsEnabled()?' with your per-offer copied discounts':reduction?` with discount reduced by ${reduction} percentage point${reduction===1?'':'s'}`:' with vendor discounts as-is'} to paste into WhatsApp.`;
      setTimeout(()=>{button.textContent='Copy marked items';},2000);
    }catch(e){$('copyFeedback').textContent='Could not copy marked items. Please try again.';}
  });
  async function copyText(value){
    if(navigator.clipboard && window.isSecureContext){
      try{await navigator.clipboard.writeText(value);return true;}catch(e){/* Android WebViews may need the fallback below. */}
    }
    const input=document.createElement('textarea');
    input.value=value;input.setAttribute('readonly','');
    input.style.cssText='position:fixed;left:-9999px;top:0';
    document.body.appendChild(input);input.select();
    try{return document.execCommand('copy');}finally{input.remove();}
  }
  $('resultRows').addEventListener('click',async e=>{
    const adjustment=e.target.closest('button[data-discount-key]');
    if(adjustment){
      const key=adjustment.dataset.discountKey;
      const [dIndex,oIndex]=key.split(':').map(Number);
      const offer=results[dIndex]?.offers[oIndex];
      if(!offer||!perOfferDiscountsEnabled()||markedCopyReduction()===null)return;
      const original=Number(offer.item.vendor_discount_pct);
      const current=Math.max(0,original-copyReductionFor(offer,key));
      const value=Number(Math.min(original,Math.max(0,current+Number(adjustment.dataset.discountStep))).toFixed(4));
      offerDiscounts.set(key,value);
      render();
      updateSelectionPanel();
      return;
    }
    const button=e.target.closest('button[data-copy-offer]');
    if(!button)return;
    const value=copyOffers[Number(button.dataset.copyOffer)];
    if(!value)return;
    try{
      if(!await copyText(value))throw Error('Copy failed');
      button.textContent='Copied!';
      $('copyFeedback').textContent=`Copied: ${value}`;
      setTimeout(()=>{if(button.isConnected)button.textContent='Copy';},2000);
    }catch(e){$('copyFeedback').textContent='Could not copy. Please select the vendor item name and discount manually.';}
  });
  $('resultFilter').addEventListener('change',()=>{
    for(const result of results)delete result.showInMissingView;
    render();
  });
  $('resultSort').addEventListener('change',render);
  (async()=>{
    try{
      await ShareStore.pruneStale();
      // Only adopt a pending share on the explicit Search Demand handoff.
      // Ordinary visits must not consume a file left pending by an older share.
      const explicitSharedLaunch=new URLSearchParams(location.search).get('shared')==='1';
      const file=explicitSharedLaunch?await ShareStore.takePendingSharedFile():null;
      if(file){
        await ShareStore.clearPendingSharedFile();
        if(!currentFile)await load(file);
      }else{
        const saved=await ShareStore.getDemand(demandOwner);
        if(saved&&!currentFile)await load(saved,/^Pasted demand\.txt$/.test(saved.name),true);
      }
    }
    catch(e){status('Could not restore the shared file. Use Upload Demand to select it.');}
  })();
})();
